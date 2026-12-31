// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! `arx run` child-process secret injection and streaming output masking.
//!
//! ## Security Caveat (AI Agents)
//! A shell-capable AI agent given raw secret values through `arx run` can read, transform, or
//! exfiltrate them (for example via encoding, file writes, or outbound network calls).
//! `arx run` is intended for scripts and CI-style one-offs. For AI coding agents, prefer `cx://`
//! references injected on bound hosts by the Arxiph local outbound proxy, fixed local protocol
//! endpoints, `arx hook`, or `arx agent launch` so the agent process never sees raw secret values.
//!
//! ## Security Invariants
//! - Scans current process environment variables and optional `--env-file` dotenv files for
//!   `cx://...` values (bare or embedded inside `${cx://...}`), resolving each distinct
//!   reference once.
//! - Injects resolved secrets **exclusively via child process environment variables**
//!   (`std::process::Command::env`) — **never** on child command-line arguments (`ps`-visible).
//! - Unless `--no-masking` is explicitly passed, pipes child `stdout` and `stderr` through
//!   [`SecretMasker`], replacing any resolved secret of length `>= 4` with
//!   `<concealed by Arxiph>` even across arbitrary read-buffer chunk boundaries.
//! - Zeroizes all resolved secret buffers and streaming masker state immediately on completion.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use arxiph_crypto::secret::{ExposeSecret, SecretString, secret_string};
use arxiph_store::ArxiphVault;
use clap::Args;
use zeroize::{Zeroize as _, Zeroizing};

use crate::agent::enforce_cli_seat_secret_access;
use crate::commands::secret_ref::{
    SECRET_REF_SCHEME, parse_secret_reference, resolve_secret_reference,
};
use crate::exit::{CliError, CliExitCode, CommandOutput};
use crate::session::{now_unix_secs, open_and_unlock_vault, resolve_vault_path};

/// Replacement string emitted by [`SecretMasker`] when concealing leaked secrets on stdout/stderr.
pub const CONCEALED_PLACEHOLDER: &str = "<concealed by Arxiph>";

/// Minimum byte length of a resolved secret eligible for stdout/stderr masking.
pub const MIN_MASKED_SECRET_LEN: usize = 4;

/// Arguments for `arx run`.
#[derive(Debug, Args)]
pub struct RunArgs {
    /// Dotenv file(s) containing `KEY=VALUE` / `KEY=cx://...` lines (repeatable).
    #[arg(long = "env-file")]
    pub env_files: Vec<PathBuf>,
    /// Path to a local Arxiph vault database.
    #[arg(long)]
    pub vault: Option<PathBuf>,
    /// Disable stdout/stderr secret masking (`<concealed by Arxiph>`).
    #[arg(long)]
    pub no_masking: bool,
    /// Optional AI agent seat ID or label (overrides `ARXIPH_SEAT` for access-mode enforcement).
    #[arg(long)]
    pub seat: Option<String>,
    /// Command and arguments to execute (typically passed after `--`).
    #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
    pub command: Vec<String>,
}

/// Resolved environment overlay and secret list collected for a child process.
pub struct ResolvedRunEnv {
    /// Environment variables to set on the child process (`Command::env`).
    pub env_overrides: BTreeMap<String, SecretString>,
    /// Distinct resolved secret values collected for streaming stdout/stderr masking.
    pub resolved_secrets: Vec<SecretString>,
}

/// Result of executing a child command under `arx run`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunOutcome {
    /// Exit code returned by the child process (or `128 + signal` on Unix signal termination).
    pub exit_code: i32,
}

/// Streaming byte masker that replaces any resolved secret (`len >= 4`) with
/// [`CONCEALED_PLACEHOLDER`] across arbitrary read chunk boundaries.
pub struct SecretMasker {
    secrets: Vec<Zeroizing<Vec<u8>>>,
    pending: Zeroizing<Vec<u8>>,
}

impl SecretMasker {
    /// Construct a streaming masker from resolved secret values.
    ///
    /// Ignores values shorter than [`MIN_MASKED_SECRET_LEN`] (`4` bytes), deduplicates entries,
    /// and sorts longest-first so longer overlapping secrets match before shorter prefixes.
    #[must_use]
    pub fn new(secrets: &[SecretString]) -> Self {
        let mut unique: Vec<Zeroizing<Vec<u8>>> = Vec::new();
        for sec in secrets {
            let bytes = sec.expose_secret().as_bytes();
            if bytes.len() < MIN_MASKED_SECRET_LEN {
                continue;
            }
            if !unique.iter().any(|existing| existing.as_slice() == bytes) {
                unique.push(Zeroizing::new(bytes.to_vec()));
            }
        }
        unique.sort_by_key(|a| std::cmp::Reverse(a.len()));
        Self {
            secrets: unique,
            pending: Zeroizing::new(Vec::new()),
        }
    }

    /// Push the next chunk of child output bytes, flushing all safe masked bytes to `out`.
    pub fn push_chunk(&mut self, chunk: &[u8], out: &mut impl Write) -> io::Result<()> {
        if chunk.is_empty() {
            return Ok(());
        }
        if self.secrets.is_empty() {
            out.write_all(chunk)?;
            out.flush()?;
            return Ok(());
        }

        self.pending.extend_from_slice(chunk);
        self.process_pending(out, false)?;
        out.flush()
    }

    /// Flush any remaining buffered bytes at EOF and zeroize internal state.
    pub fn finish(&mut self, out: &mut impl Write) -> io::Result<()> {
        if !self.pending.is_empty() {
            if !self.secrets.is_empty() {
                self.process_pending(out, true)?;
            }
            if !self.pending.is_empty() {
                out.write_all(self.pending.as_slice())?;
                self.pending.zeroize();
                self.pending.clear();
            }
        }
        out.flush()
    }

    fn process_pending(&mut self, out: &mut impl Write, eof: bool) -> io::Result<()> {
        while let Some((pos, match_len)) = self.find_earliest_match() {
            if !eof {
                let trailing_start = self
                    .pending
                    .len()
                    .saturating_sub(self.trailing_prefix_len());
                let longer_possible_at_pos = self.secrets.iter().any(|s| {
                    let needle = s.as_slice();
                    needle.len() > match_len
                        && self.pending.len() - pos < needle.len()
                        && needle.starts_with(&self.pending[pos..])
                });
                if trailing_start < pos || longer_possible_at_pos {
                    break;
                }
            }
            if pos > 0 {
                out.write_all(&self.pending[..pos])?;
            }
            out.write_all(CONCEALED_PLACEHOLDER.as_bytes())?;
            let remove_end = pos + match_len;
            self.pending[..remove_end].zeroize();
            self.pending.drain(..remove_end);
        }

        if !eof {
            let keep_for_prefix = self.trailing_prefix_len();
            let keep_for_deferred_match = self
                .find_earliest_match()
                .map_or(0, |(pos, _)| self.pending.len().saturating_sub(pos));
            let keep = keep_for_prefix.max(keep_for_deferred_match);
            let flush_len = self.pending.len().saturating_sub(keep);
            if flush_len > 0 {
                out.write_all(&self.pending[..flush_len])?;
                self.pending[..flush_len].zeroize();
                self.pending.drain(..flush_len);
            }
        }
        Ok(())
    }

    /// Convenience helper masking a complete byte slice in one call.
    pub fn mask_all(&mut self, input: &[u8]) -> io::Result<Vec<u8>> {
        let mut out = Vec::with_capacity(input.len());
        self.push_chunk(input, &mut out)?;
        self.finish(&mut out)?;
        Ok(out)
    }

    fn find_earliest_match(&self) -> Option<(usize, usize)> {
        let buf = self.pending.as_slice();
        let mut best: Option<(usize, usize)> = None;
        for secret in &self.secrets {
            let needle = secret.as_slice();
            if needle.len() > buf.len() {
                continue;
            }
            if let Some(pos) = find_subslice(buf, needle) {
                match best {
                    None => best = Some((pos, needle.len())),
                    Some((best_pos, best_len))
                        if pos < best_pos || (pos == best_pos && needle.len() > best_len) =>
                    {
                        best = Some((pos, needle.len()));
                    }
                    _ => {}
                }
            }
        }
        best
    }

    fn trailing_prefix_len(&self) -> usize {
        let buf = self.pending.as_slice();
        let mut keep = 0usize;
        for secret in &self.secrets {
            let s = secret.as_slice();
            let max_k = buf.len().min(s.len().saturating_sub(1));
            for k in (keep + 1..=max_k).rev() {
                if buf[buf.len() - k..] == s[..k] {
                    keep = k;
                    break;
                }
            }
        }
        keep
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// Parse dotenv lines (`KEY=VALUE` / `KEY=cx://...`), ignoring blank lines and `#` comments.
pub fn parse_env_file_contents(
    contents: &str,
    source_label: &str,
) -> Result<Vec<(String, SecretString)>, CliError> {
    let mut entries = Vec::new();
    for (idx, raw_line) in contents.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let assignment = trimmed
            .strip_prefix("export ")
            .map(str::trim_start)
            .unwrap_or(trimmed);

        let Some((raw_key, raw_val)) = assignment.split_once('=') else {
            return Err(CliError::usage(format!(
                "invalid env-file syntax in '{source_label}' line {line_no}: expected KEY=VALUE"
            )));
        };

        let key = raw_key.trim();
        if key.is_empty()
            || key
                .bytes()
                .any(|b| b == 0 || b == b'=' || b.is_ascii_whitespace())
        {
            return Err(CliError::usage(format!(
                "invalid environment variable name '{key}' in '{source_label}' line {line_no}"
            )));
        }

        let val = parse_dotenv_value(raw_val.trim(), source_label, line_no)?;
        entries.push((key.to_owned(), val));
    }
    Ok(entries)
}

fn parse_dotenv_value(
    raw: &str,
    source_label: &str,
    line_no: usize,
) -> Result<SecretString, CliError> {
    if let Some(rest) = raw.strip_prefix('"') {
        let Some(inner) = rest.strip_suffix('"') else {
            return Err(CliError::usage(format!(
                "unterminated double-quoted value in '{source_label}' line {line_no}"
            )));
        };
        let mut out = Zeroizing::new(String::with_capacity(inner.len()));
        let mut chars = inner.chars();
        while let Some(ch) = chars.next() {
            if ch == '\\' {
                match chars.next() {
                    Some('n') => out.push('\n'),
                    Some('r') => out.push('\r'),
                    Some('t') => out.push('\t'),
                    Some('"') => out.push('"'),
                    Some('\\') => out.push('\\'),
                    Some(other) => {
                        out.push('\\');
                        out.push(other);
                    }
                    None => out.push('\\'),
                }
            } else {
                out.push(ch);
            }
        }
        return Ok(secret_string(std::mem::take(&mut *out)));
    }

    if let Some(rest) = raw.strip_prefix('\'') {
        let Some(inner) = rest.strip_suffix('\'') else {
            return Err(CliError::usage(format!(
                "unterminated single-quoted value in '{source_label}' line {line_no}"
            )));
        };
        return Ok(secret_string(inner.to_owned()));
    }

    Ok(secret_string(raw.to_owned()))
}

/// Inspect whether an environment value contains any `cx://` secret reference (bare or `${cx://...}`).
#[must_use]
pub fn env_value_has_secret_ref(value: &str) -> bool {
    let trimmed = value.trim();
    if trimmed.starts_with(SECRET_REF_SCHEME) {
        return true;
    }
    let mut cursor = 0usize;
    while let Some(rel) = value[cursor..].find("${") {
        let after = cursor + rel + 2;
        if value[after..].trim_start().starts_with(SECRET_REF_SCHEME) {
            return true;
        }
        cursor = after;
    }
    false
}

/// Resolve all `cx://` references across `base_env` and optional `env_files` against `vault`.
///
/// Each distinct `cx://` reference is resolved once. Returns the child environment overrides and
/// the list of resolved secrets to feed into [`SecretMasker`].
pub async fn resolve_run_env(
    vault: &ArxiphVault,
    base_env: &[(String, String)],
    env_files: &[PathBuf],
    now_unix_secs: u64,
) -> Result<ResolvedRunEnv, CliError> {
    let mut candidates: BTreeMap<String, SecretString> = BTreeMap::new();

    for (key, val) in base_env {
        if env_value_has_secret_ref(val) {
            candidates.insert(key.clone(), secret_string(val.clone()));
        }
    }

    for path in env_files {
        let raw_contents = read_env_file(path)?;
        let source_label = path.display().to_string();
        for (key, val) in parse_env_file_contents(raw_contents.as_str(), &source_label)? {
            candidates.insert(key, val);
        }
    }

    let mut ref_cache: HashMap<String, SecretString> = HashMap::new();
    let mut env_overrides: BTreeMap<String, SecretString> = BTreeMap::new();
    let mut resolved_secrets: Vec<SecretString> = Vec::new();

    for (key, raw_val) in candidates {
        let (final_val, secrets) = resolve_env_value(
            vault,
            raw_val.expose_secret(),
            &mut ref_cache,
            now_unix_secs,
        )
        .await?;
        env_overrides.insert(key, final_val);
        resolved_secrets.extend(secrets);
    }

    Ok(ResolvedRunEnv {
        env_overrides,
        resolved_secrets,
    })
}

async fn resolve_env_value(
    vault: &ArxiphVault,
    raw: &str,
    cache: &mut HashMap<String, SecretString>,
    now_unix_secs: u64,
) -> Result<(SecretString, Vec<SecretString>), CliError> {
    let trimmed = raw.trim();
    if trimmed.starts_with(SECRET_REF_SCHEME) {
        let resolved = resolve_cached_ref(vault, trimmed, cache, now_unix_secs).await?;
        return Ok((resolved.clone(), vec![resolved]));
    }

    if !raw.contains("${") {
        return Ok((secret_string(raw.to_owned()), Vec::new()));
    }

    let mut rendered = Zeroizing::new(String::with_capacity(raw.len() + 64));
    let mut secrets = Vec::new();
    let mut cursor = 0usize;

    while let Some(rel_open) = raw[cursor..].find("${") {
        let open = cursor + rel_open;
        let after_open = open + 2;

        let Some(rel_close) = raw[after_open..].find('}') else {
            if raw[after_open..]
                .trim_start()
                .starts_with(SECRET_REF_SCHEME)
            {
                return Err(CliError::usage(
                    "unclosed '${cx://...' secret reference in environment value",
                ));
            }
            break;
        };

        let close = after_open + rel_close;
        let inner = raw[after_open..close].trim();
        let end = close + 1;

        if inner.starts_with(SECRET_REF_SCHEME) {
            rendered.push_str(&raw[cursor..open]);
            let resolved = resolve_cached_ref(vault, inner, cache, now_unix_secs).await?;
            rendered.push_str(resolved.expose_secret());
            secrets.push(resolved);
            cursor = end;
        } else {
            rendered.push_str(&raw[cursor..end]);
            cursor = end;
        }
    }

    rendered.push_str(&raw[cursor..]);
    Ok((secret_string(std::mem::take(&mut *rendered)), secrets))
}

async fn resolve_cached_ref(
    vault: &ArxiphVault,
    raw_ref: &str,
    cache: &mut HashMap<String, SecretString>,
    now_unix_secs: u64,
) -> Result<SecretString, CliError> {
    if let Some(existing) = cache.get(raw_ref) {
        return Ok(existing.clone());
    }
    let parsed = parse_secret_reference(raw_ref)?;
    let resolved = resolve_secret_reference(vault, &parsed, now_unix_secs).await?;
    cache.insert(raw_ref.to_owned(), resolved.clone());
    Ok(resolved)
}

fn read_env_file(path: &Path) -> Result<Zeroizing<String>, CliError> {
    if path.as_os_str().is_empty() {
        return Err(CliError::usage("--env-file path must not be empty"));
    }
    let text = fs::read_to_string(path).map_err(|err| {
        CliError::general(format!(
            "failed reading env file '{}': {err}",
            path.display()
        ))
    })?;
    Ok(Zeroizing::new(text))
}

/// Execute `arx run`, returning the child process's exit status code inside [`RunOutcome`].
pub async fn run_command_process(args: &RunArgs) -> Result<RunOutcome, CliError> {
    if args.command.is_empty() {
        return Err(CliError::usage(
            "arx run requires a command after `--` (e.g. `arx run -- env`)",
        ));
    }

    let process_env: Vec<(String, String)> = std::env::vars().collect();

    // Determine whether any secret reference actually needs vault access before prompting.
    let mut needs_vault = process_env
        .iter()
        .any(|(_, val)| env_value_has_secret_ref(val));
    let mut preloaded_env_overrides: BTreeMap<String, SecretString> = BTreeMap::new();

    if !needs_vault {
        for path in &args.env_files {
            let contents = read_env_file(path)?;
            let label = path.display().to_string();
            for (k, v) in parse_env_file_contents(contents.as_str(), &label)? {
                if env_value_has_secret_ref(v.expose_secret()) {
                    needs_vault = true;
                    break;
                }
                preloaded_env_overrides.insert(k, v);
            }
            if needs_vault {
                break;
            }
        }
    }

    let resolved = if needs_vault {
        let vault_path = resolve_vault_path(args.vault.as_deref())?;
        let vault = open_and_unlock_vault(&vault_path, true).await?;
        let policy_res = enforce_cli_seat_secret_access(
            &vault,
            args.seat.as_deref(),
            None,
            "env_secrets",
            "arx run",
        )
        .await;
        if let Err(err) = policy_res {
            vault.close().await;
            return Err(err);
        }
        let res = resolve_run_env(&vault, &process_env, &args.env_files, now_unix_secs()).await;
        vault.close().await;
        res?
    } else {
        ResolvedRunEnv {
            env_overrides: preloaded_env_overrides,
            resolved_secrets: Vec::new(),
        }
    };

    spawn_child_streaming(&args.command, resolved, !args.no_masking).await
}

/// Dispatch wrapper matching [`crate::dispatch_cli`]'s `Result<CommandOutput, CliError>` signature.
pub async fn run_cmd(args: RunArgs) -> Result<CommandOutput, CliError> {
    let outcome = run_command_process(&args).await?;
    if outcome.exit_code == 0 {
        Ok(CommandOutput::stdout(String::new()))
    } else {
        Err(CliError::new(
            CliExitCode::GeneralError,
            format!("child process exited with status {}", outcome.exit_code),
        ))
    }
}

/// Testable helper executing `args.command` against an already-open [`ArxiphVault`], capturing
/// masked (or unmasked) child stdout and stderr into byte buffers for assertions.
pub async fn execute_run_captured(
    vault: &ArxiphVault,
    args: &RunArgs,
    base_env: &[(String, String)],
    now_unix_secs: u64,
) -> Result<(RunOutcome, Vec<u8>, Vec<u8>), CliError> {
    if args.command.is_empty() {
        return Err(CliError::usage("arx run requires a command to execute"));
    }

    let mut has_secret_refs = base_env
        .iter()
        .any(|(_, val)| env_value_has_secret_ref(val));
    if !has_secret_refs {
        for path in &args.env_files {
            let contents = read_env_file(path)?;
            let label = path.display().to_string();
            for (_, v) in parse_env_file_contents(contents.as_str(), &label)? {
                if env_value_has_secret_ref(v.expose_secret()) {
                    has_secret_refs = true;
                    break;
                }
            }
            if has_secret_refs {
                break;
            }
        }
    }
    if has_secret_refs {
        enforce_cli_seat_secret_access(
            vault,
            args.seat.as_deref(),
            None,
            "env_secrets",
            "arx run",
        )
        .await?;
    }

    let resolved = resolve_run_env(vault, base_env, &args.env_files, now_unix_secs).await?;
    let command = args.command.clone();
    let mask_output = !args.no_masking;

    tokio::task::spawn_blocking(move || spawn_child_captured_sync(&command, resolved, mask_output))
        .await
        .map_err(|err| CliError::general(format!("child execution task failed: {err}")))?
}

async fn spawn_child_streaming(
    command: &[String],
    resolved: ResolvedRunEnv,
    mask_output: bool,
) -> Result<RunOutcome, CliError> {
    let command = command.to_vec();
    tokio::task::spawn_blocking(move || spawn_child_streaming_sync(&command, resolved, mask_output))
        .await
        .map_err(|err| CliError::general(format!("child execution task failed: {err}")))?
}

fn spawn_child_streaming_sync(
    command: &[String],
    resolved: ResolvedRunEnv,
    mask_output: bool,
) -> Result<RunOutcome, CliError> {
    let (program, program_args) = command
        .split_first()
        .ok_or_else(|| CliError::usage("arx run requires a command to execute"))?;

    let mut cmd = Command::new(program);
    // Secrets are NEVER placed on child argv; only in child process environment variables.
    cmd.args(program_args).stdin(Stdio::inherit());
    for (key, val) in &resolved.env_overrides {
        cmd.env(key, val.expose_secret());
    }

    if !mask_output || resolved.resolved_secrets.is_empty() {
        cmd.stdout(Stdio::inherit()).stderr(Stdio::inherit());
        let status = cmd.status().map_err(|err| {
            CliError::general(format!("failed executing command '{program}': {err}"))
        })?;
        drop(resolved);
        return Ok(RunOutcome {
            exit_code: exit_status_to_code(status),
        });
    }

    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = cmd
        .spawn()
        .map_err(|err| CliError::general(format!("failed spawning command '{program}': {err}")))?;

    let child_stdout = child.stdout.take();
    let child_stderr = child.stderr.take();
    let secrets = &resolved.resolved_secrets;

    let (stdout_res, stderr_res) = std::thread::scope(|scope| {
        let out_handle = scope.spawn(move || -> io::Result<()> {
            if let Some(mut reader) = child_stdout {
                let mut masker = SecretMasker::new(secrets);
                let mut sink = io::stdout().lock();
                pump_masked(&mut reader, &mut masker, &mut sink)?;
            }
            Ok(())
        });

        let err_handle = scope.spawn(move || -> io::Result<()> {
            if let Some(mut reader) = child_stderr {
                let mut masker = SecretMasker::new(secrets);
                let mut sink = io::stderr().lock();
                pump_masked(&mut reader, &mut masker, &mut sink)?;
            }
            Ok(())
        });

        let out_res = out_handle
            .join()
            .unwrap_or_else(|_| Err(io::Error::other("stdout masker thread panicked")));
        let err_res = err_handle
            .join()
            .unwrap_or_else(|_| Err(io::Error::other("stderr masker thread panicked")));
        (out_res, err_res)
    });

    let status = child
        .wait()
        .map_err(|err| CliError::general(format!("failed waiting on '{program}': {err}")))?;

    // Explicitly drop & zeroize all resolved secrets before returning.
    drop(resolved);

    stdout_res
        .map_err(|err| CliError::general(format!("failed streaming masked stdout: {err}")))?;
    stderr_res
        .map_err(|err| CliError::general(format!("failed streaming masked stderr: {err}")))?;

    Ok(RunOutcome {
        exit_code: exit_status_to_code(status),
    })
}

fn spawn_child_captured_sync(
    command: &[String],
    resolved: ResolvedRunEnv,
    mask_output: bool,
) -> Result<(RunOutcome, Vec<u8>, Vec<u8>), CliError> {
    let (program, program_args) = command
        .split_first()
        .ok_or_else(|| CliError::usage("arx run requires a command to execute"))?;

    let mut cmd = Command::new(program);
    cmd.args(program_args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (key, val) in &resolved.env_overrides {
        cmd.env(key, val.expose_secret());
    }

    let mut child = cmd
        .spawn()
        .map_err(|err| CliError::general(format!("failed spawning command '{program}': {err}")))?;

    let child_stdout = child.stdout.take();
    let child_stderr = child.stderr.take();
    let secrets: &[SecretString] = if mask_output {
        &resolved.resolved_secrets
    } else {
        &[]
    };

    let (stdout_res, stderr_res) = std::thread::scope(|scope| {
        let out_handle = scope.spawn(move || -> io::Result<Vec<u8>> {
            let mut buf = Vec::new();
            if let Some(mut reader) = child_stdout {
                let mut masker = SecretMasker::new(secrets);
                pump_masked(&mut reader, &mut masker, &mut buf)?;
            }
            Ok(buf)
        });

        let err_handle = scope.spawn(move || -> io::Result<Vec<u8>> {
            let mut buf = Vec::new();
            if let Some(mut reader) = child_stderr {
                let mut masker = SecretMasker::new(secrets);
                pump_masked(&mut reader, &mut masker, &mut buf)?;
            }
            Ok(buf)
        });

        let out_res = out_handle
            .join()
            .unwrap_or_else(|_| Err(io::Error::other("stdout capture thread panicked")));
        let err_res = err_handle
            .join()
            .unwrap_or_else(|_| Err(io::Error::other("stderr capture thread panicked")));
        (out_res, err_res)
    });

    let status = child
        .wait()
        .map_err(|err| CliError::general(format!("failed waiting on '{program}': {err}")))?;

    drop(resolved);

    let out_bytes = stdout_res
        .map_err(|err| CliError::general(format!("failed reading child stdout: {err}")))?;
    let err_bytes = stderr_res
        .map_err(|err| CliError::general(format!("failed reading child stderr: {err}")))?;

    Ok((
        RunOutcome {
            exit_code: exit_status_to_code(status),
        },
        out_bytes,
        err_bytes,
    ))
}

fn pump_masked(
    reader: &mut impl Read,
    masker: &mut SecretMasker,
    sink: &mut impl Write,
) -> io::Result<()> {
    let mut chunk = Zeroizing::new([0u8; 4096]);
    loop {
        match reader.read(chunk.as_mut_slice()) {
            Ok(0) => break,
            Ok(n) => {
                masker.push_chunk(&chunk[..n], sink)?;
                chunk[..n].zeroize();
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
    masker.finish(sink)
}

fn exit_status_to_code(status: std::process::ExitStatus) -> i32 {
    if let Some(code) = status.code() {
        return code;
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt as _;
        if let Some(sig) = status.signal() {
            return 128 + sig;
        }
    }
    1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn streaming_masker_masks_across_single_byte_chunks_and_ignores_short_secrets() {
        let secrets = vec![
            secret_string("abc".to_owned()), // len 3 < MIN_MASKED_SECRET_LEN -> NOT masked
            secret_string("s3cr3t-t0k3n!".to_owned()),
            secret_string("s3cr3t".to_owned()), // shorter overlapping secret
        ];
        let mut masker = SecretMasker::new(&secrets);
        let input = b"short=abc full=s3cr3t-t0k3n! prefix=s3cr3t tail=s3cr";
        let mut out = Vec::new();
        // Feed 1 byte at a time to stress chunk-boundary detection.
        for byte in input {
            masker.push_chunk(&[*byte], &mut out).unwrap();
        }
        masker.finish(&mut out).unwrap();

        let rendered = String::from_utf8(out).unwrap();
        assert!(rendered.contains("short=abc"));
        assert!(!rendered.contains("s3cr3t-t0k3n!"));
        assert!(!rendered.contains("s3cr3t"));
        assert_eq!(
            rendered,
            format!(
                "short=abc full={CONCEALED_PLACEHOLDER} prefix={CONCEALED_PLACEHOLDER} tail=s3cr"
            )
        );
    }

    #[test]
    fn dotenv_parser_handles_comments_exports_and_quotes() {
        let raw = "\n# comment line\nDB_PASS=cx://personal/DB/password\nexport API_URL=\"https://api.example.com?token=${cx://personal/API/secret}\"\nRAW='literal-val'\n";
        let parsed = parse_env_file_contents(raw, ".env").unwrap();
        assert_eq!(parsed.len(), 3);
        assert_eq!(parsed[0].0, "DB_PASS");
        assert_eq!(parsed[0].1.expose_secret(), "cx://personal/DB/password");
        assert_eq!(parsed[1].0, "API_URL");
        assert_eq!(
            parsed[1].1.expose_secret(),
            "https://api.example.com?token=${cx://personal/API/secret}"
        );
        assert_eq!(parsed[2].0, "RAW");
        assert_eq!(parsed[2].1.expose_secret(), "literal-val");
    }
}
