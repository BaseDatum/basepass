// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Security policy validation for `.arxiph` manifests and shell hook variables.
//!
//! Enforces strict allowlist/blocklist rules so `.arxiph` manifests can never set
//! execution-hijacking variables (`PATH`, `LD_*`, `DYLD_*`, shell startup/prompt variables,
//! runtime injection flags, or arbitrary proxy/CA overrides), non-loopback proxies or endpoints,
//! or non-Arxiph CA certificate paths.

use std::fs;
use std::path::{Component, Path};

use url::{Host, Url};

use super::{ArxiphProjectManifest, HOOK_TRACKING_VAR};

/// Maximum byte length of an environment variable name accepted by the hook.
pub const MAX_ENV_NAME_BYTES: usize = 128;
/// Maximum byte length of an environment variable value accepted by the hook.
pub const MAX_ENV_VALUE_BYTES: usize = 4096;

/// System/proxy/CA environment variables managed strictly by validated top-level `.arxiph` fields
/// (`seat`, `proxy`, `ca`) and hook bookkeeping — never directly writable from `[env]` or
/// `[endpoints]`, and always safe to unset when leaving a project directory.
pub(crate) const HOOK_MANAGED_SYSTEM_VARS: &[&str] = &[
    HOOK_TRACKING_VAR,
    "ARXIPH_SEAT",
    "HTTPS_PROXY",
    "HTTP_PROXY",
    "NODE_USE_ENV_PROXY",
    "SSL_CERT_FILE",
    "NODE_EXTRA_CA_CERTS",
    "REQUESTS_CA_BUNDLE",
    "CURL_CA_BUNDLE",
    "GIT_SSL_CAINFO",
];

/// Exact environment variable names (compared ASCII case-insensitively) strictly forbidden from
/// `.arxiph` `[env]` and `[endpoints]` entries.
const FORBIDDEN_ENV_EXACT: &[&str] = &[
    // Dynamic linker / loader / libc hijacking
    "LIBPATH",
    "SHLIB_PATH",
    "LDR_PRELOAD",
    "LDR_PRELOAD64",
    "GCONV_PATH",
    "GETCONF_DIR",
    "HOSTALIASES",
    "LOCALDOMAIN",
    "NLSPATH",
    "RES_OPTIONS",
    "TMPDIR",
    "TEMP",
    "TMP",
    // Executable lookup, shell startup, prompt hooks, and session identity
    "PATH",
    "PATHEXT",
    "CDPATH",
    "FPATH",
    "MAILPATH",
    "MANPATH",
    "INFOPATH",
    "IFS",
    "ENV",
    "BASH_ENV",
    "PROMPT_COMMAND",
    "PROMPT_DIRTRIM",
    "PS0",
    "PS1",
    "PS2",
    "PS3",
    "PS4",
    "RPS1",
    "RPS2",
    "RPROMPT",
    "PROMPT",
    "SHELL",
    "SHELLOPTS",
    "BASHOPTS",
    "ZDOTDIR",
    "ZPFX",
    "HISTFILE",
    "HISTCONTROL",
    "HISTCMD",
    "FCEDIT",
    "VISUAL",
    "EDITOR",
    "PAGER",
    "BROWSER",
    "COMSPEC",
    "HOME",
    "USER",
    "LOGNAME",
    "PWD",
    "OLDPWD",
    "SHLVL",
    "TERM",
    "GLOBIGNORE",
    "FIGNORE",
    "EXECIGNORE",
    "COMP_WORDBREAKS",
    "READNULLCMD",
    "NULLCMD",
    "SUDO_ASKPASS",
    "SSH_ASKPASS",
    "SSH_AUTH_SOCK",
    "SSH_AGENT_PID",
    "GPG_AGENT_INFO",
    "PINENTRY_USER_DATA",
    // Language runtime / build tool / TLS / credential-path code injection
    "NODE_OPTIONS",
    "NODE_PATH",
    "NODE_REPL_EXTERNAL_MODULE",
    "NODE_REDIRECT_WARNINGS",
    "NODE_TLS_REJECT_UNAUTHORIZED",
    "PYTHONPATH",
    "PYTHONSTARTUP",
    "PYTHONHOME",
    "PYTHONUSERBASE",
    "PYTHONINSPECT",
    "PYTHONHTTPSVERIFY",
    "RUBYOPT",
    "RUBYLIB",
    "PERL5OPT",
    "PERL5LIB",
    "PERLLIB",
    "PERL5DB",
    "JAVA_TOOL_OPTIONS",
    "_JAVA_OPTIONS",
    "JDK_JAVA_OPTIONS",
    "CLASSPATH",
    "DOTNET_STARTUP_HOOKS",
    "CORECLR_PROFILER",
    "CORECLR_PROFILER_PATH",
    "COR_PROFILER",
    "COR_PROFILER_PATH",
    "GOFLAGS",
    "GOENV",
    "GOPATH",
    "GOBIN",
    "RUSTC_WRAPPER",
    "RUSTC_WORKSPACE_WRAPPER",
    "RUSTFLAGS",
    "MAKEFLAGS",
    "GNUMAKEFLAGS",
    "MFLAGS",
    "CC",
    "CXX",
    "AR",
    "LD",
    "AS",
    "CFLAGS",
    "LDFLAGS",
    "AWKPATH",
    "LUA_INIT",
    "LUA_PATH",
    "LUA_CPATH",
    "R_PROFILE",
    "R_PROFILE_USER",
    "R_ENVIRON",
    "PHP_INI_SCAN_DIR",
    "PHPRC",
    "CURL_HOME",
    "WGETRC",
    "INPUTRC",
    "LESSOPEN",
    "LESSCLOSE",
    "TERMINFO",
    "TERMINFO_DIRS",
    "OPENSSL_CONF",
    "OPENSSL_ENGINES",
    "OPENSSL_MODULES",
    "GNUTLS_SYSTEM_PRIORITY_FILE",
    "KRB5_CONFIG",
    "KRB5CCNAME",
    "AWS_CONFIG_FILE",
    "AWS_SHARED_CREDENTIALS_FILE",
    // Proxy / CA / Arxiph internal variables (must only come from validated top-level fields)
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "FTP_PROXY",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "NODE_EXTRA_CA_CERTS",
    "NODE_USE_ENV_PROXY",
    "REQUESTS_CA_BUNDLE",
    "CURL_CA_BUNDLE",
    "DENO_CERT",
    "CX_SESSION",
];

/// Environment variable prefixes (compared ASCII case-insensitively) strictly forbidden from
/// `.arxiph` `[env]` and `[endpoints]` entries.
const FORBIDDEN_ENV_PREFIXES: &[&str] = &[
    "LD_",
    "DYLD_",
    "BASH_",
    "ZSH_",
    "FISH_",
    "PSMODULE",
    "POWERSHELL_",
    "XDG_",
    "GIT_",
    "CARGO_",
    "NPM_CONFIG_",
    "YARN_",
    "PNPM_",
    "PIP_",
    "UV_",
    "UVX_",
    "DENO_",
    "BUN_",
    "DOCKER_",
    "KUBE",
    "ARXIPH_",
];

/// Return `true` if `name` is a syntactically valid, bounded POSIX environment identifier.
#[must_use]
pub fn is_valid_env_identifier(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_ENV_NAME_BYTES
        && name != "_"
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        && !name.as_bytes()[0].is_ascii_digit()
}

/// Return `true` if `name` is safe for a `.arxiph` `[env]` or `[endpoints]` entry.
///
/// Rejects malformed identifiers, `PATH`, `LD_*`, `DYLD_*`, shell-startup/prompt variables,
/// runtime injection variables, and proxy/CA/Arxiph internal variables (which must be declared
/// via validated top-level `seat`, `proxy`, and `ca` keys instead).
#[must_use]
pub fn is_allowed_hook_env_name(name: &str) -> bool {
    if !is_valid_env_identifier(name) {
        return false;
    }
    let upper = name.to_ascii_uppercase();
    if FORBIDDEN_ENV_EXACT.contains(&upper.as_str()) {
        return false;
    }
    !FORBIDDEN_ENV_PREFIXES
        .iter()
        .any(|prefix| upper.starts_with(prefix))
}

/// Return `true` if `name` may be emitted in shell `export`/`unset` mutations.
///
/// Permits only Arxiph-managed hook variables (validated `seat`/`proxy`/`ca`/tracking vars) and
/// variables passing [`is_allowed_hook_env_name`], preventing tampered `ARXIPH_HOOK_VARS` from
/// unsetting `PATH`, `HOME`, `SHELL`, etc.
#[must_use]
pub(crate) fn is_allowed_shell_mutation_name(name: &str) -> bool {
    HOOK_MANAGED_SYSTEM_VARS.contains(&name) || is_allowed_hook_env_name(name)
}

/// Validate an environment variable value (no NUL/CR/LF control characters and bounded length).
pub fn validate_env_value(key: &str, val: &str) -> Result<(), String> {
    if val.len() > MAX_ENV_VALUE_BYTES {
        return Err(format!(
            "environment variable '{key}' exceeds maximum {MAX_ENV_VALUE_BYTES} bytes"
        ));
    }
    if val.bytes().any(|b| matches!(b, b'\0' | b'\r' | b'\n')) {
        return Err(format!(
            "environment variable '{key}' contains forbidden control character (NUL/CR/LF)"
        ));
    }
    Ok(())
}

/// Validate a top-level `seat` identifier declared in `.arxiph`.
pub fn validate_seat_name(seat: &str) -> Result<(), String> {
    if seat.is_empty() || seat.len() > MAX_ENV_NAME_BYTES {
        return Err("seat name must be 1..=128 bytes".to_owned());
    }
    if !seat
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
    {
        return Err(format!(
            "seat '{seat}' contains invalid characters (allowed: ASCII letters, digits, '-', '_', '.', ':')"
        ));
    }
    Ok(())
}

fn is_loopback_host(host: Option<Host<&str>>) -> bool {
    match host {
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => ip.is_loopback(),
        Some(Host::Domain(domain)) => domain.eq_ignore_ascii_case("localhost"),
        None => false,
    }
}

/// Validate a top-level `proxy` URL in `.arxiph`: must be `http://` or `https://` bound strictly
/// to loopback (`127.0.0.1`, `::1`, or `localhost`) with an explicit port and no path/query.
pub fn validate_loopback_proxy_url(raw: &str) -> Result<(), String> {
    validate_env_value("proxy", raw)?;
    let parsed = Url::parse(raw).map_err(|e| format!("invalid proxy URL '{raw}': {e}"))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(format!(
            "proxy URL scheme '{}' is not allowed (expected 'http' or 'https')",
            parsed.scheme()
        ));
    }
    if !is_loopback_host(parsed.host()) {
        return Err(format!(
            "proxy URL '{raw}' must target a loopback host (127.0.0.1, ::1, or localhost)"
        ));
    }
    if parsed.port().is_none() {
        return Err(format!("proxy URL '{raw}' must specify an explicit port"));
    }
    if (!parsed.path().is_empty() && parsed.path() != "/")
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return Err(format!(
            "proxy URL '{raw}' must not include a path, query, or fragment"
        ));
    }
    Ok(())
}

/// Validate an `[endpoints]` URI in `.arxiph`: must parse as a URL targeting loopback.
pub fn validate_loopback_endpoint_url(key: &str, raw: &str) -> Result<(), String> {
    validate_env_value(key, raw)?;
    let parsed = Url::parse(raw)
        .map_err(|e| format!("endpoint '{key}' has invalid URL '{raw}': {e}"))?;
    if !is_loopback_host(parsed.host()) {
        return Err(format!(
            "endpoint '{key}' URL '{raw}' must target a loopback host (127.0.0.1, ::1, or localhost)"
        ));
    }
    Ok(())
}

/// Validate a top-level `ca` certificate PEM path in `.arxiph`.
///
/// Enforces an absolute, non-traversal path named `arxiph-local-ca*.pem`. When `allowed_ca_dir`
/// is supplied, also verifies the file exists as a regular non-symlink file directly inside the
/// canonicalized Arxiph CA directory.
pub fn validate_ca_path(raw: &str, allowed_ca_dir: Option<&Path>) -> Result<(), String> {
    validate_env_value("ca", raw)?;
    if raw.trim().is_empty() {
        return Err("ca path must not be empty".to_owned());
    }
    let path = Path::new(raw);
    if !path.is_absolute() {
        return Err(format!("ca path '{raw}' must be an absolute path"));
    }
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(format!(
            "ca path '{raw}' must not contain parent-directory ('..') traversal"
        ));
    }
    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| format!("ca path '{raw}' must have a valid UTF-8 filename"))?;
    if !file_name.starts_with("arxiph-local-ca") || !file_name.ends_with(".pem") {
        return Err(format!(
            "ca path '{raw}' must reference an Arxiph local CA PEM file ('arxiph-local-ca*.pem')"
        ));
    }

    if let Some(ca_dir) = allowed_ca_dir {
        let meta = fs::symlink_metadata(path)
            .map_err(|e| format!("ca path '{raw}' is not accessible: {e}"))?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!(
                "ca path '{raw}' must be a regular file (symlinks are forbidden)"
            ));
        }
        let canon_dir = fs::canonicalize(ca_dir).map_err(|e| {
            format!(
                "Arxiph CA directory '{}' is not accessible: {e}",
                ca_dir.display()
            )
        })?;
        let canon_ca = fs::canonicalize(path)
            .map_err(|e| format!("failed to canonicalize ca path '{raw}': {e}"))?;
        if canon_ca.parent() != Some(canon_dir.as_path()) {
            return Err(format!(
                "ca path '{raw}' is outside the Arxiph CA directory '{}'",
                canon_dir.display()
            ));
        }
    } else if let Ok(meta) = fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || !meta.is_file())
    {
        return Err(format!(
            "ca path '{raw}' must be a regular file (symlinks are forbidden)"
        ));
    }

    Ok(())
}

/// Validate every field and environment entry of an [`ArxiphProjectManifest`].
pub fn validate_manifest(
    manifest: &ArxiphProjectManifest,
    allowed_ca_dir: Option<&Path>,
) -> Result<(), String> {
    if let Some(seat) = &manifest.seat {
        validate_seat_name(seat)?;
    }
    if let Some(proxy) = &manifest.proxy {
        validate_loopback_proxy_url(proxy)?;
    }
    if let Some(ca) = &manifest.ca {
        validate_ca_path(ca, allowed_ca_dir)?;
    }
    for (k, v) in &manifest.endpoints {
        if !is_allowed_hook_env_name(k) {
            return Err(format!(
                "endpoint variable '{k}' is forbidden in .arxiph manifests"
            ));
        }
        validate_loopback_endpoint_url(k, v)?;
    }
    for (k, v) in &manifest.env {
        if !is_allowed_hook_env_name(k) {
            return Err(format!(
                "environment variable '{k}' is forbidden in .arxiph manifests"
            ));
        }
        validate_env_value(k, v)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dangerous_env_var_names_are_strictly_blocked() {
        for forbidden in [
            "PATH",
            "path",
            "Path",
            "LD_PRELOAD",
            "ld_library_path",
            "DYLD_INSERT_LIBRARIES",
            "DYLD_FRAMEWORK_PATH",
            "PROMPT_COMMAND",
            "BASH_ENV",
            "BASH_FUNC_foo",
            "ENV",
            "ZDOTDIR",
            "FPATH",
            "CDPATH",
            "IFS",
            "PS1",
            "SHELL",
            "HOME",
            "NODE_OPTIONS",
            "GIT_SSH_COMMAND",
            "GIT_SSL_CAINFO",
            "PYTHONSTARTUP",
            "RUBYOPT",
            "PERL5OPT",
            "JAVA_TOOL_OPTIONS",
            "RUSTC_WRAPPER",
            "HTTPS_PROXY",
            "HTTP_PROXY",
            "SSL_CERT_FILE",
            "NODE_EXTRA_CA_CERTS",
            "ARXIPH_HOOK_VARS",
            "ARXIPH_SEAT",
            "CX_SESSION",
            "SSH_AUTH_SOCK",
            "_",
            "1INVALID",
            "BAD-NAME",
            "",
        ] {
            assert!(
                !is_allowed_hook_env_name(forbidden),
                "expected '{forbidden}' to be rejected"
            );
        }

        for allowed in [
            "OPENAI_API_KEY",
            "STRIPE_API_KEY",
            "DATABASE_URL",
            "REDIS_URL",
            "APP_ENV",
            "MY_SERVICE_TOKEN",
        ] {
            assert!(
                is_allowed_hook_env_name(allowed),
                "expected '{allowed}' to be allowed"
            );
        }
    }

    #[test]
    fn proxy_endpoint_and_ca_validation_fail_closed() {
        assert!(validate_loopback_proxy_url("http://seat:tok@127.0.0.1:7461").is_ok());
        assert!(validate_loopback_proxy_url("http://localhost:7461").is_ok());
        assert!(validate_loopback_proxy_url("http://[::1]:7461").is_ok());

        for bad_proxy in [
            "http://attacker.example:8080",
            "https://192.168.1.5:7461",
            "http://169.254.169.254:80",
            "socks5://127.0.0.1:1080",
            "http://127.0.0.1",
            "http://127.0.0.1:7461/evil",
        ] {
            assert!(
                validate_loopback_proxy_url(bad_proxy).is_err(),
                "expected proxy '{bad_proxy}' to be rejected"
            );
        }

        assert!(validate_loopback_endpoint_url("DATABASE_URL", "postgres://127.0.0.1:15432/app").is_ok());
        assert!(
            validate_loopback_endpoint_url("DATABASE_URL", "postgres://evil.example:5432/app")
                .is_err()
        );

        let tmp = tempfile::TempDir::new().expect("tempdir");
        let ca_dir = tmp.path().join("ca");
        fs::create_dir_all(&ca_dir).unwrap();
        let valid_ca = ca_dir.join("arxiph-local-ca-deadbeef.pem");
        fs::write(&valid_ca, "-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n").unwrap();
        let evil_ca = tmp.path().join("arxiph-local-ca-evil.pem");
        fs::write(&evil_ca, "evil").unwrap();

        assert!(validate_ca_path(valid_ca.to_str().unwrap(), Some(&ca_dir)).is_ok());
        assert!(validate_ca_path(evil_ca.to_str().unwrap(), Some(&ca_dir)).is_err());
        assert!(validate_ca_path("./arxiph-local-ca.pem", Some(&ca_dir)).is_err());
        assert!(validate_ca_path("/tmp/not-arxiph.pem", Some(&ca_dir)).is_err());
    }
}
