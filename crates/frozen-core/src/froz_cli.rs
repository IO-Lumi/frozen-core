//! CLI entry point for the FROZ terminal frontend.

use std::env;
use std::ffi::OsString;
use std::io::{self, IsTerminal};
use std::path::{Path, PathBuf};

use frozen_proxy::control::default_control_path;

use crate::launcher::{launch_in_new_terminal, LaunchEnv};
use crate::tui::{self, TuiConfig};
use crate::VERSION;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrozOptions {
    /// Development mode: open FROZ in a new terminal window.
    pub launch_new_terminal: bool,
    pub control: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FrozCommand {
    Help,
    Version,
    Run(FrozOptions),
}

pub fn usage() -> &'static str {
    "FROZ — frozen-core terminal frontend

Usage:
  froz [OPTIONS]
  froz --tui [--foreground]
  cargo tui

Options:
  --tui             Open FROZ in a new terminal window (development mode).
                    The current terminal stays available for Cargo output.
  --foreground      Run in the current terminal and never spawn a new window.
  --control <PATH>  Engine control socket path (default: FROZEN_CORE_CONTROL,
                    or the user runtime directory).
  -h, --help        Show this help.
  -V, --version     Show the version.

Development commands never install files or modify PATH:
  cargo run -p frozen-core --bin froz -- --tui
  cargo tui
  cargo tui --foreground"
}

pub fn parse_args(args: &[OsString]) -> Result<FrozCommand, String> {
    let mut tui = false;
    let mut foreground = false;
    let mut control: Option<PathBuf> = None;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        let text = arg
            .to_str()
            .ok_or_else(|| "arguments must be valid UTF-8".to_string())?;
        match text {
            "-h" | "--help" => return Ok(FrozCommand::Help),
            "-V" | "--version" => return Ok(FrozCommand::Version),
            "--tui" => tui = true,
            "--foreground" => foreground = true,
            // Cargo aliases that already include `--` can introduce a literal
            // separator before trailing flags; FROZ has no positional args.
            "--" => {}
            "--control" => {
                let value = iter
                    .next()
                    .ok_or_else(|| "--control requires a path".to_string())?;
                if value.is_empty() {
                    return Err("--control requires a non-empty path".into());
                }
                control = Some(PathBuf::from(value));
            }
            _ if text.starts_with("--control=") => {
                let value = &text["--control=".len()..];
                if value.is_empty() {
                    return Err("--control requires a non-empty path".into());
                }
                control = Some(PathBuf::from(value));
            }
            other => return Err(format!("unknown option: {other}")),
        }
    }
    Ok(FrozCommand::Run(FrozOptions {
        launch_new_terminal: tui && !foreground,
        control,
    }))
}

/// Arguments used for the foreground child launched inside the new terminal.
pub fn foreground_child_args(control_path: &Path) -> Vec<OsString> {
    vec![
        OsString::from("--foreground"),
        OsString::from("--control"),
        control_path.as_os_str().to_os_string(),
    ]
}

pub fn run(command: FrozCommand) -> Result<(), Box<dyn std::error::Error>> {
    match command {
        FrozCommand::Help => {
            println!("{}", usage());
            Ok(())
        }
        FrozCommand::Version => {
            println!("froz {VERSION}");
            Ok(())
        }
        FrozCommand::Run(options) => run_frontend(options),
    }
}

fn run_frontend(options: FrozOptions) -> Result<(), Box<dyn std::error::Error>> {
    let control_path = match options.control {
        Some(path) => path,
        None => default_control_path()?,
    };
    let interactive = io::stdin().is_terminal() && io::stdout().is_terminal();

    if options.launch_new_terminal {
        let exe = env::current_exe()?;
        let child_args = foreground_child_args(&control_path);
        let launch_env = LaunchEnv::from_process();
        match launch_in_new_terminal(&exe, &child_args, &launch_env) {
            Ok(report) => {
                println!("FROZ launched in {} (pid {})", report.terminal, report.pid);
                return Ok(());
            }
            Err(error) => {
                let reason = format!("could not open a new terminal: {error}");
                if !interactive {
                    return Err(format!(
                        "{reason}; stdin/stdout are not an interactive terminal, so the \
                         foreground fallback is unavailable (run `froz --foreground` from a terminal)"
                    )
                    .into());
                }
                eprintln!("froz: {reason}");
                eprintln!(
                    "froz: falling back to the current terminal \
                     (pass --foreground to skip terminal detection)"
                );
            }
        }
    }

    if !interactive {
        return Err(
            "FROZ requires an interactive terminal (stdin and stdout must be a TTY); \
             run it from a terminal or use `froz --tui` to open a new window"
                .into(),
        );
    }
    run_tui_blocking(control_path)
}

fn run_tui_blocking(control_path: PathBuf) -> Result<(), Box<dyn std::error::Error>> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(tui::run(TuiConfig { control_path }))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(values: &[&str]) -> Vec<OsString> {
        values.iter().map(OsString::from).collect()
    }

    #[test]
    fn plain_invocation_runs_in_foreground() {
        let command = parse_args(&[]).unwrap();
        assert_eq!(
            command,
            FrozCommand::Run(FrozOptions {
                launch_new_terminal: false,
                control: None,
            })
        );
    }

    #[test]
    fn tui_spawns_unless_foreground_is_requested() {
        let command = parse_args(&args(&["--tui"])).unwrap();
        assert_eq!(
            command,
            FrozCommand::Run(FrozOptions {
                launch_new_terminal: true,
                control: None,
            })
        );
        for values in [
            vec!["--tui", "--foreground"],
            vec!["--foreground", "--tui"],
            vec!["--foreground"],
            vec!["--", "--foreground"],
        ] {
            let command = parse_args(&args(&values)).unwrap();
            assert_eq!(
                command,
                FrozCommand::Run(FrozOptions {
                    launch_new_terminal: false,
                    control: None,
                }),
                "values: {values:?}"
            );
        }
        let command = parse_args(&args(&["--tui", "--", "--foreground"])).unwrap();
        assert_eq!(
            command,
            FrozCommand::Run(FrozOptions {
                launch_new_terminal: false,
                control: None,
            })
        );
    }

    #[test]
    fn control_path_and_help_version_parse() {
        let command = parse_args(&args(&["--tui", "--control", "/tmp/c.sock"])).unwrap();
        assert_eq!(
            command,
            FrozCommand::Run(FrozOptions {
                launch_new_terminal: true,
                control: Some(PathBuf::from("/tmp/c.sock")),
            })
        );
        let command = parse_args(&args(&["--control=/tmp/d.sock"])).unwrap();
        assert_eq!(
            command,
            FrozCommand::Run(FrozOptions {
                launch_new_terminal: false,
                control: Some(PathBuf::from("/tmp/d.sock")),
            })
        );
        assert!(matches!(
            parse_args(&args(&["--help"])).unwrap(),
            FrozCommand::Help
        ));
        assert!(matches!(
            parse_args(&args(&["--version"])).unwrap(),
            FrozCommand::Version
        ));
        assert!(parse_args(&args(&["--control"])).is_err());
        assert!(parse_args(&args(&["--control="])).is_err());
        assert!(parse_args(&args(&["--unknown"])).is_err());
        assert!(parse_args(&args(&["positional"])).is_err());
    }

    #[test]
    fn child_arguments_force_foreground_and_carry_control_path() {
        let args = foreground_child_args(Path::new("/tmp/control socket"));
        assert_eq!(
            args,
            vec![
                OsString::from("--foreground"),
                OsString::from("--control"),
                OsString::from("/tmp/control socket"),
            ]
        );
        let command = parse_args(&args).unwrap();
        assert_eq!(
            command,
            FrozCommand::Run(FrozOptions {
                launch_new_terminal: false,
                control: Some(PathBuf::from("/tmp/control socket")),
            })
        );
    }
}
