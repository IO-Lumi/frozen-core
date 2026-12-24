use std::env;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static NEXT_DIR: AtomicU64 = AtomicU64::new(1);

fn temp_dir(name: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let id = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
    let dir = env::temp_dir().join(format!(
        "frozen-core-cli-{name}-{}-{nanos}-{id}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    dir
}

fn fake_terminal(dir: &Path, log: &Path) -> PathBuf {
    let script = dir.join("fake-terminal");
    let content = format!(
        "#!/bin/sh\nprintf '%s\\n' \"$@\" > '{}'\nexit 0\n",
        log.display()
    );
    fs::write(&script, content).unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
    script
}

fn assert_no_install_side_effects(home: &Path) {
    assert!(
        !home.join(".local").exists(),
        "development launch must not install binaries"
    );
    assert!(
        !home.join(".bashrc").exists(),
        "development launch must not modify shell profiles"
    );
    assert!(
        !home.join(".profile").exists(),
        "development launch must not modify shell profiles"
    );
}

#[test]
fn versions_are_synchronized() {
    let froz = Command::new(env!("CARGO_BIN_EXE_froz"))
        .arg("--version")
        .output()
        .unwrap();
    assert!(froz.status.success());
    let froz_stdout = String::from_utf8(froz.stdout).unwrap();
    assert_eq!(
        froz_stdout.trim(),
        format!("froz {}", env!("CARGO_PKG_VERSION"))
    );

    let engine = Command::new(env!("CARGO_BIN_EXE_frozen-core"))
        .arg("--version")
        .output()
        .unwrap();
    assert!(engine.status.success());
    let engine_stdout = String::from_utf8(engine.stdout).unwrap();
    assert_eq!(
        engine_stdout.trim(),
        format!("frozen-core {}", env!("CARGO_PKG_VERSION"))
    );
}

#[test]
fn help_and_install_help_describe_supported_commands() {
    let froz = Command::new(env!("CARGO_BIN_EXE_froz"))
        .arg("--help")
        .output()
        .unwrap();
    assert!(froz.status.success());
    let help = String::from_utf8(froz.stdout).unwrap();
    for expected in ["--tui", "--foreground", "--control", "cargo tui"] {
        assert!(help.contains(expected), "help missing {expected}: {help}");
    }

    let install_help = Command::new(env!("CARGO_BIN_EXE_frozen-core"))
        .args(["install", "--help"])
        .output()
        .unwrap();
    assert!(install_help.status.success());
    let text = String::from_utf8(install_help.stdout).unwrap();
    for expected in [
        "FROZ terminal UI",
        "--bin-dir",
        "--prefix",
        "--no-modify-path",
    ] {
        assert!(
            text.contains(expected),
            "install help missing {expected}: {text}"
        );
    }
}

#[test]
fn install_command_installs_both_executables_and_configures_profile_path() {
    let dir = temp_dir("install");
    let home = dir.join("home");
    let prefix = dir.join("prefix");
    fs::create_dir_all(&home).unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_frozen-core"))
        .args(["install", "--prefix"])
        .arg(&prefix)
        .env("HOME", &home)
        .env("SHELL", "/bin/bash")
        .env("PATH", "/usr/bin:/bin")
        .env_remove("FROZEN_CORE_PREFIX")
        .env_remove("PREFIX")
        .env_remove("XDG_CONFIG_HOME")
        .env_remove("ZDOTDIR")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains("engine:"), "{stdout}");
    assert!(stdout.contains("froz:"), "{stdout}");
    assert!(stdout.contains("added"), "{stdout}");

    let bin_dir = prefix.join("bin");
    let engine = bin_dir.join("frozen-core");
    let froz = bin_dir.join("froz");
    for executable in [&engine, &froz] {
        let meta = fs::metadata(executable).unwrap();
        assert!(meta.is_file(), "{} is not a file", executable.display());
        assert_eq!(meta.permissions().mode() & 0o777, 0o755);
    }

    let engine_version = Command::new(&engine).arg("--version").output().unwrap();
    assert!(engine_version.status.success());
    assert_eq!(
        String::from_utf8(engine_version.stdout).unwrap().trim(),
        format!("frozen-core {}", env!("CARGO_PKG_VERSION"))
    );
    let froz_version = Command::new(&froz).arg("--version").output().unwrap();
    assert!(froz_version.status.success());
    assert_eq!(
        String::from_utf8(froz_version.stdout).unwrap().trim(),
        format!("froz {}", env!("CARGO_PKG_VERSION"))
    );

    let bashrc = fs::read_to_string(home.join(".bashrc")).unwrap();
    assert!(bashrc.contains("# >>> frozen-core PATH >>>"), "{bashrc}");
    assert!(
        bashrc.contains(&prefix.join("bin").display().to_string()),
        "{bashrc}"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn tui_dev_launch_spawns_configured_terminal_without_installing_or_path_changes() {
    let dir = temp_dir("launch");
    let home = dir.join("home");
    let runtime = dir.join("runtime");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&runtime).unwrap();
    let log = dir.join("args.log");
    let script = fake_terminal(&dir, &log);

    let output = Command::new(env!("CARGO_BIN_EXE_froz"))
        .arg("--tui")
        .env("HOME", &home)
        .env("XDG_RUNTIME_DIR", &runtime)
        .env("FROZ_TERMINAL", &script)
        .env_remove("DISPLAY")
        .env_remove("WAYLAND_DISPLAY")
        .env_remove("TERMINAL")
        .env_remove("FROZEN_CORE_CONTROL")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(
        stdout.contains("FROZ launched in fake-terminal"),
        "{stdout}"
    );

    let logged = fs::read_to_string(&log).unwrap();
    let lines: Vec<_> = logged.lines().collect();
    assert_eq!(lines.len(), 5, "{lines:?}");
    assert_eq!(lines[0], "-e");
    assert!(
        Path::new(lines[1]).is_file(),
        "logged executable missing: {:?}",
        lines[1]
    );
    assert_eq!(lines[2], "--foreground");
    assert_eq!(lines[3], "--control");
    assert_eq!(
        PathBuf::from(lines[4]),
        runtime.join("frozen-core").join("control.sock")
    );
    assert_no_install_side_effects(&home);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn explicit_foreground_mode_never_spawns_a_terminal_even_without_a_tty() {
    let dir = temp_dir("foreground");
    let home = dir.join("home");
    let runtime = dir.join("runtime");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&runtime).unwrap();
    let log = dir.join("should-not-exist.log");
    let script = fake_terminal(&dir, &log);

    let output = Command::new(env!("CARGO_BIN_EXE_froz"))
        .args(["--tui", "--foreground"])
        .env("HOME", &home)
        .env("XDG_RUNTIME_DIR", &runtime)
        .env("FROZ_TERMINAL", &script)
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(
        !log.exists(),
        "foreground mode must not spawn the terminal launcher"
    );
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.contains("interactive terminal"), "{stderr}");
    assert!(
        !stderr.contains("could not open a new terminal"),
        "{stderr}"
    );
    assert_no_install_side_effects(&home);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn tui_launch_without_display_or_tty_reports_clear_error() {
    let dir = temp_dir("headless");
    let home = dir.join("home");
    let runtime = dir.join("runtime");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&runtime).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_froz"))
        .arg("--tui")
        .env("HOME", &home)
        .env("XDG_RUNTIME_DIR", &runtime)
        .env_remove("DISPLAY")
        .env_remove("WAYLAND_DISPLAY")
        .env_remove("TERMINAL")
        .env_remove("FROZ_TERMINAL")
        .env_remove("FROZEN_CORE_CONTROL")
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.contains("no graphical display detected"), "{stderr}");
    assert!(stderr.contains("--foreground"), "{stderr}");
    assert_no_install_side_effects(&home);
    let _ = fs::remove_dir_all(&dir);
}
