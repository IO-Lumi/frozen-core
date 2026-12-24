//! Separate-terminal launcher for `froz --tui`.
//!
//! The launcher resolves a terminal emulator from the user's configuration
//! (`FROZ_TERMINAL`, `TERMINAL`), or from a short list of common Linux
//! emulators. Arguments are always passed as an argv vector through
//! [`std::process::Command`]; no shell is ever involved.

use std::env;
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

/// Common Linux terminal emulators, in auto-detection order.
pub const AUTO_TERMINALS: &[&str] = &[
    "xdg-terminal-exec",
    "kitty",
    "foot",
    "alacritty",
    "wezterm",
    "ghostty",
    "gnome-terminal",
    "konsole",
    "xfce4-terminal",
    "xterm",
    "urxvt",
    "st",
];

const STARTUP_PROBE: Duration = Duration::from_millis(150);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaunchPlan {
    pub program: PathBuf,
    pub args: Vec<OsString>,
    pub terminal_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaunchReport {
    pub terminal: String,
    pub program: PathBuf,
    pub pid: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaunchError {
    pub attempts: Vec<String>,
}

impl LaunchError {
    pub fn attempts(&self) -> &[String] {
        &self.attempts
    }
}

impl fmt::Display for LaunchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.attempts.len() == 1 {
            write!(f, "{}", self.attempts[0])
        } else {
            write!(f, "unable to open a new terminal:")?;
            for attempt in &self.attempts {
                write!(f, "\n  - {attempt}")?;
            }
            Ok(())
        }
    }
}

impl std::error::Error for LaunchError {}

/// Process environment relevant to terminal selection.
#[derive(Debug, Clone, Default)]
pub struct LaunchEnv {
    pub froz_terminal: Option<String>,
    pub terminal: Option<String>,
    pub path: Option<OsString>,
    pub wayland_display: Option<OsString>,
    pub display: Option<OsString>,
}

impl LaunchEnv {
    pub fn from_process() -> Self {
        let config = |key: &str| {
            env::var_os(key)
                .filter(|value| !value.is_empty())
                .and_then(|value| value.into_string().ok())
        };
        Self {
            froz_terminal: config("FROZ_TERMINAL"),
            terminal: config("TERMINAL"),
            path: env::var_os("PATH").filter(|value| !value.is_empty()),
            wayland_display: env::var_os("WAYLAND_DISPLAY").filter(|value| !value.is_empty()),
            display: env::var_os("DISPLAY").filter(|value| !value.is_empty()),
        }
    }

    pub fn has_display(&self) -> bool {
        self.wayland_display
            .as_ref()
            .is_some_and(|value| !value.is_empty())
            || self.display.as_ref().is_some_and(|value| !value.is_empty())
    }
}

/// Builds the ordered list of terminal launch plans, without spawning.
pub fn build_plans(
    froz_exe: &Path,
    child_args: &[OsString],
    env: &LaunchEnv,
) -> Result<Vec<LaunchPlan>, LaunchError> {
    let mut plans: Vec<LaunchPlan> = Vec::new();
    let mut attempts: Vec<String> = Vec::new();

    if let Some(configured) = env.froz_terminal.as_deref() {
        match plan_from_command(configured, froz_exe, child_args, env) {
            Ok(plan) => plans.push(plan),
            Err(error) => {
                return Err(LaunchError {
                    attempts: vec![format!("FROZ_TERMINAL={configured:?}: {error}")],
                });
            }
        }
    } else if let Some(configured) = env.terminal.as_deref() {
        match plan_from_command(configured, froz_exe, child_args, env) {
            Ok(plan) => push_unique(&mut plans, plan),
            Err(error) => attempts.push(format!("TERMINAL={configured:?}: {error}")),
        }
    }

    if env.has_display() {
        for name in AUTO_TERMINALS {
            if let Ok(program) = resolve_program(name, env.path.as_deref()) {
                let plan = LaunchPlan {
                    args: terminal_args(name, &[], froz_exe, child_args),
                    program,
                    terminal_name: (*name).to_string(),
                };
                push_unique(&mut plans, plan);
            }
        }
    } else if plans.is_empty() {
        attempts.push(
            "no graphical display detected (DISPLAY and WAYLAND_DISPLAY are unset); \
             run with --foreground to use the current terminal"
                .to_string(),
        );
    }

    if plans.is_empty() {
        if attempts.is_empty() {
            attempts.push(format!(
                "no supported terminal emulator found (looked for: {}); \
                 set FROZ_TERMINAL or run with --foreground",
                AUTO_TERMINALS.join(", ")
            ));
        }
        return Err(LaunchError { attempts });
    }
    Ok(plans)
}

/// Spawns the FROZ executable in a new terminal window and returns once the
/// terminal process has started successfully. The caller's terminal is never
/// attached to the child.
pub fn launch_in_new_terminal(
    froz_exe: &Path,
    child_args: &[OsString],
    env: &LaunchEnv,
) -> Result<LaunchReport, LaunchError> {
    let plans = build_plans(froz_exe, child_args, env)?;
    let mut attempts = Vec::new();
    for plan in plans {
        match spawn_plan(&plan) {
            Ok(pid) => {
                return Ok(LaunchReport {
                    terminal: plan.terminal_name,
                    program: plan.program,
                    pid,
                });
            }
            Err(error) => attempts.push(format!("{}: {error}", plan.terminal_name)),
        }
    }
    Err(LaunchError { attempts })
}

fn spawn_plan(plan: &LaunchPlan) -> Result<u32, String> {
    let mut command = Command::new(&plan.program);
    command
        .args(&plan.args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let mut child = command
        .spawn()
        .map_err(|error| format!("failed to start {}: {error}", plan.program.display()))?;
    let pid = child.id();

    // Catch terminal emulators that start and immediately fail (for example,
    // when no display server is reachable). Daemonizing launchers that exit
    // successfully right away are treated as launched.
    std::thread::sleep(STARTUP_PROBE);
    match child.try_wait() {
        Ok(Some(status)) if !status.success() => Err(format!("exited immediately with {status}")),
        Ok(Some(_)) | Ok(None) => Ok(pid),
        Err(error) => Err(format!("could not check terminal process: {error}")),
    }
}

fn push_unique(plans: &mut Vec<LaunchPlan>, plan: LaunchPlan) {
    if !plans
        .iter()
        .any(|existing| existing.program == plan.program && existing.args == plan.args)
    {
        plans.push(plan);
    }
}

fn plan_from_command(
    configured: &str,
    froz_exe: &Path,
    child_args: &[OsString],
    env: &LaunchEnv,
) -> Result<LaunchPlan, String> {
    let tokens = split_command_line(configured)?;
    let Some((program, extra)) = tokens.split_first() else {
        return Err("terminal command is empty".into());
    };
    let resolved = resolve_program(program, env.path.as_deref())?;
    let basename = resolved
        .file_name()
        .and_then(OsStr::to_str)
        .or_else(|| Path::new(program).file_name().and_then(OsStr::to_str))
        .ok_or_else(|| format!("invalid terminal executable: {program}"))?
        .to_string();
    Ok(LaunchPlan {
        args: terminal_args(&basename, extra, froz_exe, child_args),
        program: resolved,
        terminal_name: basename,
    })
}

fn terminal_args(
    basename: &str,
    extra: &[String],
    froz_exe: &Path,
    child_args: &[OsString],
) -> Vec<OsString> {
    let mut args: Vec<OsString> = extra.iter().map(OsString::from).collect();
    let exe = froz_exe.as_os_str().to_os_string();
    let mut push = |items: &[&str]| {
        args.extend(items.iter().map(OsString::from));
    };
    match basename {
        "xdg-terminal-exec" => {
            push(&["--app-id=froz", "--title=FROZ", "--"]);
            args.push(exe);
            args.extend(child_args.iter().cloned());
        }
        "kitty" => {
            push(&["--class=froz", "--title=FROZ"]);
            args.push(exe);
            args.extend(child_args.iter().cloned());
        }
        "foot" | "footclient" => {
            push(&["--app-id=froz", "--title=FROZ", "--"]);
            args.push(exe);
            args.extend(child_args.iter().cloned());
        }
        "alacritty" => {
            push(&["--class=froz", "--title", "FROZ", "-e"]);
            args.push(exe);
            args.extend(child_args.iter().cloned());
        }
        "wezterm" => {
            push(&["start", "--always-new-process", "--"]);
            args.push(exe);
            args.extend(child_args.iter().cloned());
        }
        "ghostty" => {
            push(&["--class=froz", "--title=FROZ", "-e"]);
            args.push(exe);
            args.extend(child_args.iter().cloned());
        }
        "gnome-terminal" => {
            push(&["--class=froz", "--title=FROZ", "--"]);
            args.push(exe);
            args.extend(child_args.iter().cloned());
        }
        "konsole" => {
            push(&["--new-window", "--title", "FROZ", "-e"]);
            args.push(exe);
            args.extend(child_args.iter().cloned());
        }
        "xfce4-terminal" => {
            push(&["--class=froz", "--title=FROZ", "-x"]);
            args.push(exe);
            args.extend(child_args.iter().cloned());
        }
        "xterm" | "st" => {
            push(&["-T", "FROZ", "-e"]);
            args.push(exe);
            args.extend(child_args.iter().cloned());
        }
        "urxvt" => {
            push(&["-title", "FROZ", "-e"]);
            args.push(exe);
            args.extend(child_args.iter().cloned());
        }
        // User-supplied custom terminals follow the xterm-style `-e` convention.
        _ => {
            push(&["-e"]);
            args.push(exe);
            args.extend(child_args.iter().cloned());
        }
    }
    args
}

/// Splits a configured terminal command into argv without shell expansion.
/// Single quotes, double quotes and backslash escapes are supported; nothing
/// is executed through a shell.
pub fn split_command_line(input: &str) -> Result<Vec<String>, String> {
    if input.contains('\0') {
        return Err("terminal command contains a NUL byte".into());
    }
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum State {
        Normal,
        Single,
        Double,
    }
    let mut state = State::Normal;
    let mut chars = input.chars();
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut has_token = false;

    while let Some(ch) = chars.next() {
        match state {
            State::Normal => match ch {
                ' ' | '\t' | '\n' | '\r' => {
                    if has_token {
                        tokens.push(std::mem::take(&mut current));
                        has_token = false;
                    }
                }
                '\'' => {
                    state = State::Single;
                    has_token = true;
                }
                '"' => {
                    state = State::Double;
                    has_token = true;
                }
                '\\' => {
                    let escaped = chars
                        .next()
                        .ok_or_else(|| "terminal command ends with a backslash".to_string())?;
                    current.push(escaped);
                    has_token = true;
                }
                other => {
                    current.push(other);
                    has_token = true;
                }
            },
            State::Single => {
                if ch == '\'' {
                    state = State::Normal;
                } else {
                    current.push(ch);
                }
            }
            State::Double => match ch {
                '"' => state = State::Normal,
                '\\' => match chars.next() {
                    Some('"') => current.push('"'),
                    Some('\\') => current.push('\\'),
                    Some(other) => {
                        current.push('\\');
                        current.push(other);
                    }
                    None => return Err("terminal command ends with a backslash".into()),
                },
                other => current.push(other),
            },
        }
    }
    if state != State::Normal {
        return Err("terminal command has an unterminated quote".into());
    }
    if has_token {
        tokens.push(current);
    }
    Ok(tokens)
}

fn resolve_program(program: &str, path_var: Option<&OsStr>) -> Result<PathBuf, String> {
    if program.is_empty() {
        return Err("terminal executable is empty".into());
    }
    if program.contains('/') {
        let path = PathBuf::from(program);
        return if is_executable_file(&path) {
            Ok(path)
        } else {
            Err(format!("{program} is not an executable file"))
        };
    }
    let Some(path_var) = path_var else {
        return Err(format!("{program} not found (PATH is unset)"));
    };
    for dir in env::split_paths(path_var) {
        let dir = if dir.as_os_str().is_empty() {
            PathBuf::from(".")
        } else {
            dir
        };
        let candidate = dir.join(program);
        if is_executable_file(&candidate) {
            return Ok(candidate);
        }
    }
    Err(format!("{program} not found on PATH"))
}

fn is_executable_file(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    match std::fs::metadata(path) {
        Ok(metadata) => metadata.is_file() && (metadata.permissions().mode() & 0o111) != 0,
        Err(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    static NEXT_DIR: AtomicU64 = AtomicU64::new(1);

    fn temp_dir(name: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let id = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
        let dir = env::temp_dir().join(format!(
            "frozen-core-launcher-{name}-{}-{nanos}-{id}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        dir
    }

    fn write_executable(path: &Path, content: &str) {
        use std::os::unix::fs::PermissionsExt;
        fs::write(path, content).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }

    fn env_with_path(dir: &Path) -> LaunchEnv {
        LaunchEnv {
            path: Some(dir.as_os_str().to_os_string()),
            display: Some(OsString::from(":0")),
            ..Default::default()
        }
    }

    #[test]
    fn split_command_line_supports_quotes_and_rejects_malformed_input() {
        assert_eq!(
            split_command_line("kitty --single-instance").unwrap(),
            vec!["kitty", "--single-instance"]
        );
        assert_eq!(
            split_command_line("myterm --title 'two words' --flag=\"a b\"").unwrap(),
            vec!["myterm", "--title", "two words", "--flag=a b"]
        );
        assert_eq!(
            split_command_line(r"myterm --path=/tmp/a\ b").unwrap(),
            vec!["myterm", "--path=/tmp/a b"]
        );
        assert!(split_command_line("myterm 'unterminated").is_err());
        assert!(split_command_line("myterm trailing\\").is_err());
        assert!(split_command_line("myterm\0bad").is_err());
    }

    #[test]
    fn configured_terminal_is_preferred_and_argv_is_structured() {
        let dir = temp_dir("preferred");
        write_executable(&dir.join("kitty"), "#!/bin/sh\nexit 0\n");
        write_executable(&dir.join("foot"), "#!/bin/sh\nexit 0\n");
        let mut env = env_with_path(&dir);
        env.froz_terminal = Some("foot --font-size=12".into());
        env.terminal = Some("kitty".into());

        let exe = Path::new("/opt/frozen core/froz");
        let child_args = vec![
            OsString::from("--foreground"),
            OsString::from("--control"),
            OsString::from("/tmp/control socket"),
        ];
        let plans = build_plans(exe, &child_args, &env).unwrap();
        assert_eq!(plans[0].terminal_name, "foot");
        assert_eq!(plans[0].program, dir.join("foot"));
        let expected: Vec<OsString> = [
            "--font-size=12",
            "--app-id=froz",
            "--title=FROZ",
            "--",
            "/opt/frozen core/froz",
            "--foreground",
            "--control",
            "/tmp/control socket",
        ]
        .into_iter()
        .map(OsString::from)
        .collect();
        assert_eq!(plans[0].args, expected);
        assert_eq!(plans[1].terminal_name, "kitty");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn unknown_configured_terminal_uses_generic_execute_flag() {
        let dir = temp_dir("generic");
        write_executable(&dir.join("myterm"), "#!/bin/sh\nexit 0\n");
        let mut env = env_with_path(&dir);
        env.froz_terminal = Some("\"myterm\" --mode 'two words'".into());
        let plans = build_plans(
            Path::new("/bin/froz"),
            &[OsString::from("--foreground")],
            &env,
        )
        .unwrap();
        assert_eq!(plans[0].terminal_name, "myterm");
        assert_eq!(
            plans[0].args,
            vec![
                OsString::from("--mode"),
                OsString::from("two words"),
                OsString::from("-e"),
                OsString::from("/bin/froz"),
                OsString::from("--foreground"),
            ]
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn auto_detection_uses_supported_order_and_skips_missing_configured_terminal() {
        let dir = temp_dir("auto");
        write_executable(&dir.join("kitty"), "#!/bin/sh\nexit 0\n");
        write_executable(&dir.join("xterm"), "#!/bin/sh\nexit 0\n");
        let mut env = env_with_path(&dir);
        env.terminal = Some("missing-terminal".into());
        let plans = build_plans(Path::new("/bin/froz"), &[], &env).unwrap();
        let names: Vec<_> = plans
            .iter()
            .map(|plan| plan.terminal_name.as_str())
            .collect();
        assert_eq!(names, vec!["kitty", "xterm"]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn headless_environment_produces_clear_error() {
        let dir = temp_dir("headless");
        write_executable(&dir.join("kitty"), "#!/bin/sh\nexit 0\n");
        let mut env = env_with_path(&dir);
        env.display = None;
        env.wayland_display = None;
        let error = build_plans(Path::new("/bin/froz"), &[], &env).unwrap_err();
        let rendered = error.to_string();
        assert!(rendered.contains("no graphical display"), "{rendered}");
        assert!(rendered.contains("--foreground"), "{rendered}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn invalid_explicit_froz_terminal_is_not_silently_ignored() {
        let dir = temp_dir("bad");
        write_executable(&dir.join("kitty"), "#!/bin/sh\nexit 0\n");
        let mut env = env_with_path(&dir);
        env.froz_terminal = Some("missing-terminal".into());
        let error = build_plans(Path::new("/bin/froz"), &[], &env).unwrap_err();
        assert_eq!(error.attempts().len(), 1);
        assert!(error.attempts()[0].contains("FROZ_TERMINAL"));
        assert!(error.attempts()[0].contains("missing-terminal"));

        env.froz_terminal = Some("kitty 'unterminated".into());
        let error = build_plans(Path::new("/bin/froz"), &[], &env).unwrap_err();
        assert!(error.attempts()[0].contains("unterminated quote"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn launcher_passes_arguments_literally_without_a_shell() {
        let dir = temp_dir("spawn");
        let log = dir.join("args.txt");
        let script = format!(
            "#!/bin/sh\nprintf '%s\\n' \"$@\" > '{}'\nexit 0\n",
            log.display()
        );
        write_executable(&dir.join("faketerm"), &script);
        let mut env = env_with_path(&dir);
        env.froz_terminal = Some("faketerm".into());

        let exe = dir.join("froz binary");
        let tricky = "/tmp/a b; echo injected $(false) `x`";
        let child_args = vec![
            OsString::from("--foreground"),
            OsString::from("--control"),
            OsString::from(tricky),
        ];
        let report = launch_in_new_terminal(&exe, &child_args, &env).unwrap();
        assert_eq!(report.terminal, "faketerm");
        assert_eq!(report.program, dir.join("faketerm"));
        assert!(report.pid > 0);

        let logged = fs::read_to_string(&log).unwrap();
        let lines: Vec<_> = logged.lines().collect();
        assert_eq!(
            lines,
            vec![
                "-e",
                exe.to_str().unwrap(),
                "--foreground",
                "--control",
                tricky,
            ]
        );
        let _ = fs::remove_dir_all(&dir);
    }
}
