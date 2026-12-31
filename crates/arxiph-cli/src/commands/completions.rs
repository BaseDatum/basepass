// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! `arx completions <bash|zsh|fish|powershell|elvish>` shell completion generator.

use std::io;

use clap::{Args, Command};
use clap_complete::{Shell, generate};

use crate::exit::{CliError, CommandOutput};

/// Arguments for `arx completions <SHELL>`.
#[derive(Debug, Args)]
pub struct CompletionsArgs {
    /// Target shell (`bash`, `zsh`, `fish`, `powershell`, `elvish`).
    #[arg(value_enum)]
    pub shell: Shell,
}

/// Generate a completion script for `args.shell` into a UTF-8 string.
pub fn render_completions(shell: Shell, cmd: &mut Command) -> Result<String, CliError> {
    let mut buf = Vec::new();
    generate(shell, cmd, "arx", &mut buf);
    String::from_utf8(buf)
        .map_err(|err| CliError::general(format!("completion script was not valid UTF-8: {err}")))
}

/// Execute `arx completions <SHELL>` and return the generated script on stdout.
pub fn run_completions(
    args: CompletionsArgs,
    cmd: &mut Command,
) -> Result<CommandOutput, CliError> {
    let script = render_completions(args.shell, cmd)?;
    Ok(CommandOutput::stdout(script))
}

/// Write completions directly to an arbitrary [`io::Write`] sink.
pub fn write_completions(shell: Shell, cmd: &mut Command, out: &mut dyn io::Write) {
    generate(shell, cmd, "arx", out);
}
