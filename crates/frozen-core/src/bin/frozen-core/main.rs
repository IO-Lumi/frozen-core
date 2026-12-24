//! frozen-core engine daemon and installer.
//!
//! Running the engine never launches the FROZ terminal UI. FROZ can attach to a
//! running engine through the local control socket (see `frozen_proxy::control`).
#![forbid(unsafe_code)]

use std::env;
use std::ffi::OsString;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use frozen_core::config::{self, Config};
use frozen_core::install;
use frozen_core::subscription::HttpFetcher;
use frozen_core::vpn::VpnManager;
use frozen_core::VERSION;
use frozen_proxy::control::{default_control_path, ControlServer};
use frozen_proxy::outbound::{Direct, SystemResolver};
use frozen_proxy::router::StaticRouter;
use frozen_proxy::{Engine, EngineConfig};

const DEFAULT_LISTEN: &str = config::DEFAULT_LISTEN;

#[derive(Debug, Clone)]
struct RunArgs {
    listen: Option<SocketAddr>,
    no_inbound: bool,
    config: Option<PathBuf>,
    control: Option<PathBuf>,
    no_control: bool,
}

impl Default for RunArgs {
    fn default() -> Self {
        Self {
            listen: None,
            no_inbound: false,
            config: None,
            control: None,
            no_control: false,
        }
    }
}

enum Command {
    Run(RunArgs),
    Install(install::InstallArgs),
    Help,
    RunHelp,
    InstallHelp,
    Version,
}

fn parse_args(args: Vec<OsString>) -> Result<Command, String> {
    let Some(first) = args.first() else {
        return Ok(Command::Run(RunArgs::default()));
    };
    let first = first
        .to_str()
        .ok_or_else(|| "command name must be valid UTF-8".to_string())?;
    let rest = &args[1..];
    match first {
        "help" | "-h" | "--help" if rest.is_empty() => Ok(Command::Help),
        "version" | "-V" | "--version" if rest.is_empty() => Ok(Command::Version),
        "run" => parse_run(rest),
        "install" => match install::InstallArgs::parse(rest)? {
            Some(parsed) => Ok(Command::Install(parsed)),
            None => Ok(Command::InstallHelp),
        },
        _ if first.starts_with('-') => parse_run(&args),
        other => Err(format!("unknown command: {other}")),
    }
}

fn parse_run(args: &[OsString]) -> Result<Command, String> {
    let mut parsed = RunArgs::default();
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        let text = arg
            .to_str()
            .ok_or_else(|| "run options must be valid UTF-8".to_string())?;
        if text == "-h" || text == "--help" {
            return Ok(Command::RunHelp);
        }
        if text == "--no-inbound" {
            parsed.no_inbound = true;
        } else if text == "--no-control" {
            parsed.no_control = true;
        } else if text == "--listen" || text == "--control" || text == "--config" {
            let value = iter
                .next()
                .ok_or_else(|| format!("{text} requires a value"))?;
            if value.is_empty() {
                return Err(format!("{text} requires a non-empty value"));
            }
            apply_run_value(&mut parsed, text, value)?;
        } else if let Some(value) = text.strip_prefix("--listen=") {
            if value.is_empty() {
                return Err("--listen requires a non-empty value".into());
            }
            apply_run_value(&mut parsed, "--listen", value.as_ref())?;
        } else if let Some(value) = text.strip_prefix("--control=") {
            if value.is_empty() {
                return Err("--control requires a non-empty value".into());
            }
            apply_run_value(&mut parsed, "--control", PathBuf::from(value).as_os_str())?;
        } else if let Some(value) = text.strip_prefix("--config=") {
            if value.is_empty() {
                return Err("--config requires a non-empty value".into());
            }
            apply_run_value(&mut parsed, "--config", PathBuf::from(value).as_os_str())?;
        } else {
            return Err(format!("unknown run option: {text}"));
        }
    }
    Ok(Command::Run(parsed))
}

fn apply_run_value(
    parsed: &mut RunArgs,
    option: &str,
    value: &std::ffi::OsStr,
) -> Result<(), String> {
    match option {
        "--listen" => {
            let value = value
                .to_str()
                .ok_or_else(|| "--listen must be valid UTF-8".to_string())?;
            parsed.listen = Some(
                value
                    .parse()
                    .map_err(|_| format!("invalid listen address: {value}"))?,
            );
        }
        "--control" => {
            if value.is_empty() {
                return Err("--control requires a non-empty path".into());
            }
            parsed.control = Some(PathBuf::from(value));
        }
        "--config" => {
            if value.is_empty() {
                return Err("--config requires a non-empty path".into());
            }
            parsed.config = Some(PathBuf::from(value));
        }
        _ => unreachable!(),
    }
    Ok(())
}

fn print_help() {
    println!(
        "frozen-core {VERSION}\n\n\
         Usage:\n\
           frozen-core [run] [OPTIONS]     Run the proxy engine\n\
           frozen-core install [OPTIONS]   Install frozen-core and froz\n\
           frozen-core --version\n\
           frozen-core --help\n\n\
         Run options:\n\
           --config <PATH>    Config file (default: $FROZEN_CORE_CONFIG or\n\
                              $XDG_CONFIG_HOME/frozen-core/config.toml)\n\
           --listen <ADDR>    Override the mixed proxy listen address\n\
                              (default from config: {DEFAULT_LISTEN})\n\
           --no-inbound       Disable proxy inbounds (VPN profiles cannot open)\n\
           --control <PATH>   Control socket path\n\
           --no-control       Disable the control socket\n\n\
         VPN profiles and subscriptions are added from the FROZ VPN tab (+).\n\
         Install options: run `frozen-core install --help`."
    );
}

fn print_run_help() {
    println!(
        "Usage: frozen-core [run] [OPTIONS]\n\n\
         Options:\n\
           --config <PATH>    Config file (default: $FROZEN_CORE_CONFIG or\n\
                              $XDG_CONFIG_HOME/frozen-core/config.toml)\n\
           --listen <ADDR>    Override the mixed proxy listen address\n\
                              (default from config: {DEFAULT_LISTEN})\n\
           --no-inbound       Disable proxy inbounds (VPN profiles cannot open)\n\
           --control <PATH>   Control socket path (default: user runtime directory)\n\
           --no-control       Disable the control socket\n\
           -h, --help         Show this help"
    );
}

fn print_install_report(report: &install::InstallReport) {
    let engine_action = if report.engine_copied {
        "installed"
    } else {
        "already in place"
    };
    let froz_action = if report.froz_copied {
        "installed"
    } else {
        "already in place"
    };
    println!("frozen-core {VERSION}");
    println!(
        "  engine: {} ({engine_action})",
        report.engine_path.display()
    );
    println!("  froz:   {} ({froz_action})", report.froz_path.display());
    match &report.path_action {
        install::PathAction::AlreadyOnPath => {
            println!("  PATH:   {} is already on PATH", report.bin_dir.display());
        }
        install::PathAction::ProfileUpdated(path) => {
            println!(
                "  PATH:   added {} to PATH in {}",
                report.bin_dir.display(),
                path.display()
            );
            println!(
                "          open a new terminal or run: source {}",
                path.display()
            );
        }
        install::PathAction::ProfileAlreadyConfigured(path) => {
            println!(
                "  PATH:   {} already configured in {}",
                report.bin_dir.display(),
                path.display()
            );
        }
        install::PathAction::SkippedByFlag => {
            println!("  PATH:   not modified (--no-modify-path)");
        }
        install::PathAction::SystemPathNotOnPath => {
            println!("  PATH:   {} is not in PATH", report.bin_dir.display());
        }
        install::PathAction::NoProfileAvailable => {
            println!("  PATH:   could not determine a shell profile");
        }
    }
    for warning in &report.warnings {
        eprintln!("warning: {warning}");
    }
}

fn run_engine(args: RunArgs) -> Result<(), Box<dyn std::error::Error>> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async move {
        let config_path = match args.config {
            Some(path) => path,
            None => Config::default_path().map_err(boxed_error)?,
        };
        let config = Config::load(&config_path, true).map_err(boxed_error)?;

        let router = Arc::new(StaticRouter::new("direct"));
        let engine = Engine::new(EngineConfig::default(), router.clone());
        engine
            .outbounds
            .add(Arc::new(Direct::new("direct", Arc::new(SystemResolver))))?;

        let manager = VpnManager::new(
            engine.clone(),
            router.clone(),
            config_path.clone(),
            config,
            args.listen,
            !args.no_inbound,
            Arc::new(HttpFetcher),
        )
        .map_err(boxed_error)?;

        let control = if args.no_control {
            None
        } else {
            let path = match args.control {
                Some(path) => path,
                None => default_control_path()?,
            };
            match ControlServer::bind_with(
                engine.clone(),
                router.clone(),
                manager.clone(),
                &path,
            )
            .await
            {
                Ok(server) => {
                    println!("control socket: {}", server.path().display());
                    Some(server)
                }
                Err(error) => {
                    engine.shutdown(Duration::from_secs(1)).await;
                    return Err(Box::new(error) as Box<dyn std::error::Error>);
                }
            }
        };

        println!("frozen-core {VERSION} engine ready");
        println!("config: {}", config_path.display());
        println!(
            "VPN is closed; open a profile from the FROZ VPN tab (+ adds a subscription or share link)"
        );
        let refresh_task = manager.spawn_initial_refresh();

        println!("press Ctrl+C to stop");
        wait_for_shutdown().await?;
        println!("shutting down frozen-core");
        if let Some(task) = refresh_task {
            task.abort();
        }
        if let Some(server) = control {
            server.shutdown().await;
        }
        let _ = manager.close_vpn().await;
        engine.shutdown(Duration::from_secs(5)).await;
        Ok::<(), Box<dyn std::error::Error>>(())
    })
}

async fn wait_for_shutdown() -> std::io::Result<()> {
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    tokio::select! {
        result = tokio::signal::ctrl_c() => result,
        _ = terminate.recv() => Ok(()),
    }
}

fn boxed_error(message: String) -> Box<dyn std::error::Error> {
    Box::new(std::io::Error::other(message))
}

fn run_install(args: install::InstallArgs) -> Result<(), Box<dyn std::error::Error>> {
    let env = install::InstallEnv::from_process().map_err(boxed_error)?;
    let report = install::install(&args, &env).map_err(boxed_error)?;
    print_install_report(&report);
    Ok(())
}

fn main() {
    let command = match parse_args(env::args_os().skip(1).collect()) {
        Ok(command) => command,
        Err(error) => {
            eprintln!("frozen-core: {error}\n");
            eprintln!("{}", install::InstallArgs::usage());
            std::process::exit(2);
        }
    };
    let result = match command {
        Command::Help => {
            print_help();
            Ok(())
        }
        Command::RunHelp => {
            print_run_help();
            Ok(())
        }
        Command::InstallHelp => {
            println!("{}", install::InstallArgs::usage());
            Ok(())
        }
        Command::Version => {
            println!("frozen-core {VERSION}");
            Ok(())
        }
        Command::Run(args) => run_engine(args),
        Command::Install(args) => run_install(args),
    };
    if let Err(error) = result {
        eprintln!("frozen-core: {error}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(values: &[&str]) -> Vec<OsString> {
        values.iter().map(OsString::from).collect()
    }

    #[test]
    fn parses_bare_run_and_flags() {
        match parse_args(args(&[])).unwrap() {
            Command::Run(run) => {
                assert!(run.listen.is_none());
                assert!(!run.no_inbound && !run.no_control && run.control.is_none());
                assert!(run.config.is_none());
            }
            _ => panic!("expected run command"),
        }
        match parse_args(args(&[
            "--listen",
            "127.0.0.1:9999",
            "--no-inbound",
            "--no-control",
            "--config",
            "/tmp/frozen.toml",
        ]))
        .unwrap()
        {
            Command::Run(run) => {
                assert_eq!(run.listen.unwrap().to_string(), "127.0.0.1:9999");
                assert!(run.no_inbound && run.no_control);
                assert_eq!(run.config, Some(PathBuf::from("/tmp/frozen.toml")));
            }
            _ => panic!("expected run command"),
        }
        match parse_args(args(&["run", "--control=/tmp/frozen.sock"])).unwrap() {
            Command::Run(run) => assert_eq!(run.control, Some(PathBuf::from("/tmp/frozen.sock"))),
            _ => panic!("expected run command"),
        }
        match parse_args(args(&["run", "--config=/tmp/other.toml"])).unwrap() {
            Command::Run(run) => assert_eq!(run.config, Some(PathBuf::from("/tmp/other.toml"))),
            _ => panic!("expected run command"),
        }
    }

    #[test]
    fn parses_top_level_commands() {
        assert!(matches!(
            parse_args(args(&["--help"])).unwrap(),
            Command::Help
        ));
        assert!(matches!(
            parse_args(args(&["--version"])).unwrap(),
            Command::Version
        ));
        assert!(matches!(
            parse_args(args(&["run", "--help"])).unwrap(),
            Command::RunHelp
        ));
        assert!(matches!(
            parse_args(args(&["install", "--help"])).unwrap(),
            Command::InstallHelp
        ));
        assert!(parse_args(args(&["bogus"])).is_err());
        assert!(parse_args(args(&["run", "--listen", "nope"])).is_err());
        assert!(parse_args(args(&["install", "--bogus"])).is_err());
    }
}
