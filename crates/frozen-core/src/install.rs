use std::env;
use std::ffi::OsString;
use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

const PATH_BEGIN: &str = "# >>> frozen-core PATH >>>";
const PATH_END: &str = "# <<< frozen-core PATH <<<";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallArgs {
    pub bin_dir: Option<PathBuf>,
    pub prefix: Option<PathBuf>,
    pub source_dir: Option<PathBuf>,
    pub no_modify_path: bool,
}

impl InstallArgs {
    /// Returns `Ok(None)` for `--help`.
    pub fn parse(args: &[OsString]) -> Result<Option<Self>, String> {
        let mut parsed = Self {
            bin_dir: None,
            prefix: None,
            source_dir: None,
            no_modify_path: false,
        };
        let mut iter = args.iter();
        while let Some(arg) = iter.next() {
            let text = arg
                .to_str()
                .ok_or_else(|| "install options must be valid UTF-8".to_string())?;
            match text {
                "-h" | "--help" => return Ok(None),
                "--no-modify-path" => parsed.no_modify_path = true,
                "--bin-dir" | "--prefix" | "--source-dir" => {
                    let value = iter
                        .next()
                        .ok_or_else(|| format!("{text} requires a path"))?;
                    if value.is_empty() {
                        return Err(format!("{text} requires a non-empty path"));
                    }
                    let path = PathBuf::from(value);
                    match text {
                        "--bin-dir" => parsed.bin_dir = Some(path),
                        "--prefix" => parsed.prefix = Some(path),
                        "--source-dir" => parsed.source_dir = Some(path),
                        _ => unreachable!(),
                    }
                }
                _ if text.starts_with("--bin-dir=") => {
                    parsed.bin_dir =
                        Some(non_empty_path(&text["--bin-dir=".len()..], "--bin-dir")?);
                }
                _ if text.starts_with("--prefix=") => {
                    parsed.prefix = Some(non_empty_path(&text["--prefix=".len()..], "--prefix")?);
                }
                _ if text.starts_with("--source-dir=") => {
                    parsed.source_dir = Some(non_empty_path(
                        &text["--source-dir=".len()..],
                        "--source-dir",
                    )?);
                }
                _ => return Err(format!("unknown install option: {text}")),
            }
        }
        Ok(Some(parsed))
    }

    pub fn usage() -> &'static str {
        "Usage: frozen-core install [OPTIONS]\n\n\
         Installs the frozen-core engine and the FROZ terminal UI, then ensures the\n\
         installation directory is available in PATH through the shell profile.\n\n\
         Options:\n\
           --bin-dir <DIR>     Install into this directory (highest priority)\n\
           --prefix <DIR>      Install into <DIR>/bin (default: $HOME/.local/bin)\n\
           --source-dir <DIR>  Directory containing built frozen-core and froz\n\
           --no-modify-path    Do not update shell profiles\n\
           -h, --help          Show this help"
    }
}

fn non_empty_path(value: &str, option: &str) -> Result<PathBuf, String> {
    if value.is_empty() {
        Err(format!("{option} requires a non-empty path"))
    } else {
        Ok(PathBuf::from(value))
    }
}

#[derive(Debug, Clone)]
pub struct InstallEnv {
    pub home: Option<PathBuf>,
    pub xdg_config_home: Option<PathBuf>,
    pub zdotdir: Option<PathBuf>,
    pub shell: Option<String>,
    pub current_path: Option<OsString>,
    pub prefix_env: Option<PathBuf>,
    pub current_exe: PathBuf,
}

impl InstallEnv {
    pub fn from_process() -> Result<Self, String> {
        let current_exe =
            env::current_exe().map_err(|e| format!("cannot locate current executable: {e}"))?;
        let path_var = |key: &str| {
            env::var_os(key)
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
        };
        Ok(Self {
            home: path_var("HOME"),
            xdg_config_home: env::var_os("XDG_CONFIG_HOME")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from),
            zdotdir: env::var_os("ZDOTDIR")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from),
            shell: env::var("SHELL").ok().filter(|s| !s.is_empty()),
            current_path: env::var_os("PATH"),
            prefix_env: path_var("FROZEN_CORE_PREFIX").or_else(|| path_var("PREFIX")),
            current_exe,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PathAction {
    AlreadyOnPath,
    ProfileUpdated(PathBuf),
    ProfileAlreadyConfigured(PathBuf),
    SkippedByFlag,
    SystemPathNotOnPath,
    NoProfileAvailable,
}

#[derive(Debug, Clone)]
pub struct InstallReport {
    pub bin_dir: PathBuf,
    pub engine_path: PathBuf,
    pub froz_path: PathBuf,
    pub engine_copied: bool,
    pub froz_copied: bool,
    pub path_action: PathAction,
    pub warnings: Vec<String>,
}

pub fn install(args: &InstallArgs, env: &InstallEnv) -> Result<InstallReport, String> {
    let source_dir = args.source_dir.clone().unwrap_or_else(|| {
        env.current_exe
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_default()
    });
    if source_dir.as_os_str().is_empty() {
        return Err("cannot determine source directory; pass --source-dir".into());
    }
    let engine_source = source_dir.join("frozen-core");
    let froz_source = source_dir.join("froz");
    for source in [&engine_source, &froz_source] {
        let meta = fs::metadata(source).map_err(|e| {
            format!(
                "missing build artifact {}: {e}\nbuild both targets first with: cargo build --release --workspace --bins",
                source.display()
            )
        })?;
        if !meta.is_file() {
            return Err(format!(
                "build artifact is not a file: {}",
                source.display()
            ));
        }
    }

    let bin_dir = resolve_bin_dir(args, env)?;
    fs::create_dir_all(&bin_dir).map_err(|e| {
        format!(
            "cannot create installation directory {}: {e}",
            bin_dir.display()
        )
    })?;
    let engine_dest = bin_dir.join("frozen-core");
    let froz_dest = bin_dir.join("froz");

    let engine_copied = install_file(&engine_source, &engine_dest)?;
    let froz_copied = install_file(&froz_source, &froz_dest)?;

    let mut warnings = Vec::new();
    let path_action = manage_path(args, env, &bin_dir, &mut warnings)?;

    Ok(InstallReport {
        bin_dir,
        engine_path: engine_dest,
        froz_path: froz_dest,
        engine_copied,
        froz_copied,
        path_action,
        warnings,
    })
}

fn resolve_bin_dir(args: &InstallArgs, env: &InstallEnv) -> Result<PathBuf, String> {
    if let Some(dir) = &args.bin_dir {
        return Ok(dir.clone());
    }
    if let Some(prefix) = args.prefix.clone().or_else(|| env.prefix_env.clone()) {
        return Ok(prefix.join("bin"));
    }
    let home = env
        .home
        .as_ref()
        .ok_or_else(|| "HOME is not set; pass --bin-dir or --prefix".to_string())?;
    Ok(home.join(".local").join("bin"))
}

fn install_file(source: &Path, destination: &Path) -> Result<bool, String> {
    if destination.exists() {
        let same = match (fs::canonicalize(source), fs::canonicalize(destination)) {
            (Ok(a), Ok(b)) => a == b,
            _ => false,
        };
        if same {
            return Ok(false);
        }
    }
    let parent = destination
        .parent()
        .ok_or_else(|| format!("invalid destination path: {}", destination.display()))?;
    let file_name = destination
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| format!("invalid destination path: {}", destination.display()))?;
    let tmp = parent.join(format!(".{file_name}.install-{}.tmp", std::process::id()));
    let result = (|| -> io::Result<()> {
        let _ = fs::remove_file(&tmp);
        fs::copy(source, &tmp)?;
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o755))?;
        fs::rename(&tmp, destination)?;
        Ok(())
    })();
    if let Err(error) = result {
        let _ = fs::remove_file(&tmp);
        return Err(format!(
            "cannot install {} to {}: {error}",
            source.display(),
            destination.display()
        ));
    }
    Ok(true)
}

fn manage_path(
    args: &InstallArgs,
    env: &InstallEnv,
    bin_dir: &Path,
    warnings: &mut Vec<String>,
) -> Result<PathAction, String> {
    if path_contains_bin(env.current_path.as_deref(), bin_dir) {
        return Ok(PathAction::AlreadyOnPath);
    }
    if is_system_bin_dir(bin_dir) {
        warnings.push(format!(
            "{} is not in the current PATH; add it through your system shell configuration",
            bin_dir.display()
        ));
        return Ok(PathAction::SystemPathNotOnPath);
    }
    if args.no_modify_path {
        warnings.push(format!(
            "PATH was not modified; add {} to PATH or use the absolute path to froz",
            bin_dir.display()
        ));
        return Ok(PathAction::SkippedByFlag);
    }
    let Some((profile, kind)) = profile_path(env) else {
        warnings.push(format!(
            "could not determine a shell profile; add {} to PATH manually",
            bin_dir.display()
        ));
        return Ok(PathAction::NoProfileAvailable);
    };
    let block = path_block(kind, bin_dir);
    if update_profile(&profile, &block)? {
        Ok(PathAction::ProfileUpdated(profile))
    } else {
        Ok(PathAction::ProfileAlreadyConfigured(profile))
    }
}

fn path_contains_bin(path_var: Option<&std::ffi::OsStr>, bin_dir: &Path) -> bool {
    let Some(path_var) = path_var else {
        return false;
    };
    let wanted = normalized_dir(bin_dir);
    env::split_paths(path_var).any(|entry| normalized_dir(&entry) == wanted)
}

fn normalized_dir(path: &Path) -> PathBuf {
    let trimmed = path.to_string_lossy();
    let trimmed = trimmed.trim_end_matches('/');
    let candidate = if trimmed.is_empty() && path.is_absolute() {
        PathBuf::from("/")
    } else {
        PathBuf::from(trimmed)
    };
    fs::canonicalize(&candidate).unwrap_or(candidate)
}

fn is_system_bin_dir(bin_dir: &Path) -> bool {
    let text = bin_dir.to_string_lossy();
    text == "/bin"
        || text == "/sbin"
        || text == "/usr/bin"
        || text == "/usr/sbin"
        || text == "/usr/local/bin"
        || text.starts_with("/usr/")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProfileKind {
    Posix,
    Fish,
}

fn profile_path(env: &InstallEnv) -> Option<(PathBuf, ProfileKind)> {
    let home = env.home.as_ref()?;
    let shell = env
        .shell
        .as_deref()
        .and_then(|value| Path::new(value).file_name())
        .and_then(|name| name.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    match shell.as_str() {
        "fish" => {
            let config = env
                .xdg_config_home
                .clone()
                .unwrap_or_else(|| home.join(".config"));
            Some((config.join("fish").join("config.fish"), ProfileKind::Fish))
        }
        "zsh" => {
            let dir = env.zdotdir.clone().unwrap_or_else(|| home.clone());
            Some((dir.join(".zshrc"), ProfileKind::Posix))
        }
        "bash" => Some((home.join(".bashrc"), ProfileKind::Posix)),
        _ => Some((home.join(".profile"), ProfileKind::Posix)),
    }
}

fn shell_quote_posix(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('\'');
    for ch in value.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

fn shell_quote_fish(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('\'');
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\'' => out.push_str("\\'"),
            _ => out.push(ch),
        }
    }
    out.push('\'');
    out
}

fn path_block(kind: ProfileKind, bin_dir: &Path) -> String {
    let rendered = bin_dir.to_string_lossy();
    let body = match kind {
        ProfileKind::Posix => format!(
            "__frozen_core_bin={quoted}\n\
             case \":$PATH:\" in\n\
             \t*\":$__frozen_core_bin:\"*) ;;\n\
             \t*) export PATH=\"$__frozen_core_bin:$PATH\" ;;\n\
             esac\n\
             unset __frozen_core_bin\n",
            quoted = shell_quote_posix(&rendered)
        ),
        ProfileKind::Fish => format!(
            "fish_add_path --prepend -- {}\n",
            shell_quote_fish(&rendered)
        ),
    };
    format!("{PATH_BEGIN}\n{body}{PATH_END}\n")
}

fn update_profile(path: &Path, block: &str) -> Result<bool, String> {
    let existing = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(error) if error.kind() == io::ErrorKind::NotFound => String::new(),
        Err(error) if error.kind() == io::ErrorKind::InvalidData => {
            return Err(format!(
                "shell profile {} is not valid UTF-8; re-run with --no-modify-path",
                path.display()
            ));
        }
        Err(error) => {
            return Err(format!(
                "cannot read shell profile {}: {error}",
                path.display()
            ))
        }
    };

    let new_content = if let Some(start) = existing.find(PATH_BEGIN) {
        match existing[start..].find(PATH_END) {
            Some(relative_end) => {
                let mut end = start + relative_end + PATH_END.len();
                if existing[end..].starts_with('\n') {
                    end += 1;
                }
                let mut updated = String::with_capacity(existing.len() + block.len());
                updated.push_str(&existing[..start]);
                updated.push_str(block);
                updated.push_str(&existing[end..]);
                updated
            }
            None => {
                return Err(format!(
                    "shell profile {} has a malformed frozen-core PATH block (missing end marker)",
                    path.display()
                ))
            }
        }
    } else {
        let mut updated = existing.clone();
        if !updated.is_empty() && !updated.ends_with('\n') {
            updated.push('\n');
        }
        if !updated.is_empty() {
            updated.push('\n');
        }
        updated.push_str(block);
        updated
    };

    if new_content == existing {
        return Ok(false);
    }
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| {
                format!("cannot create profile directory {}: {e}", parent.display())
            })?;
        }
    }
    fs::write(path, new_content)
        .map_err(|e| format!("cannot write shell profile {}: {e}", path.display()))?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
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
            "frozen-core-install-{name}-{}-{nanos}-{id}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn fake_env(root: &Path, shell: &str) -> InstallEnv {
        let home = root.join("home");
        fs::create_dir_all(&home).unwrap();
        InstallEnv {
            home: Some(home),
            xdg_config_home: None,
            zdotdir: None,
            shell: Some(format!("/usr/bin/{shell}")),
            current_path: Some(OsString::from("/usr/bin:/bin")),
            prefix_env: None,
            current_exe: root.join("src").join("frozen-core"),
        }
    }

    fn fake_build(root: &Path) -> PathBuf {
        let source = root.join("src");
        fs::create_dir_all(&source).unwrap();
        fs::write(source.join("frozen-core"), b"engine-binary").unwrap();
        fs::write(source.join("froz"), b"froz-binary").unwrap();
        source
    }

    #[test]
    fn install_copies_both_binaries_and_updates_profile_idempotently() {
        let root = temp_dir("copies");
        let source = fake_build(&root);
        let env = fake_env(&root, "bash");
        let args = InstallArgs {
            bin_dir: None,
            prefix: None,
            source_dir: Some(source),
            no_modify_path: false,
        };
        let report = install(&args, &env).unwrap();
        assert_eq!(
            report.bin_dir,
            env.home.as_ref().unwrap().join(".local/bin")
        );
        assert_eq!(fs::read(&report.engine_path).unwrap(), b"engine-binary");
        assert_eq!(fs::read(&report.froz_path).unwrap(), b"froz-binary");
        assert!(report.engine_copied && report.froz_copied);
        for path in [&report.engine_path, &report.froz_path] {
            let mode = fs::metadata(path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o755);
        }
        let bashrc = env.home.as_ref().unwrap().join(".bashrc");
        assert!(matches!(report.path_action, PathAction::ProfileUpdated(ref p) if *p == bashrc));
        let content = fs::read_to_string(&bashrc).unwrap();
        assert!(content.contains(PATH_BEGIN));
        assert!(content.contains("__frozen_core_bin="));
        assert!(content.contains(".local/bin"));
        assert_eq!(content.matches(PATH_BEGIN).count(), 1);

        // Reinstalling from a different source replaces the block, never duplicates it.
        let second = install(&args, &env).unwrap();
        assert!(matches!(
            second.path_action,
            PathAction::ProfileAlreadyConfigured(_)
        ));
        let content2 = fs::read_to_string(&bashrc).unwrap();
        assert_eq!(content, content2);

        // Installing from the destination directory itself is a no-op copy.
        let same_dir_args = InstallArgs {
            bin_dir: Some(report.bin_dir.clone()),
            prefix: None,
            source_dir: Some(report.bin_dir.clone()),
            no_modify_path: false,
        };
        let third = install(&same_dir_args, &env).unwrap();
        assert!(!third.engine_copied && !third.froz_copied);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn install_preserves_existing_profile_and_handles_quotes() {
        let root = temp_dir("quotes");
        let source = fake_build(&root);
        let env = fake_env(&root, "bash");
        let bashrc = env.home.as_ref().unwrap().join(".bashrc");
        fs::write(&bashrc, "export EXISTING=1\nalias ll='ls -l'").unwrap();
        let bin_dir = root.join("bin with 'quote' and space");
        let args = InstallArgs {
            bin_dir: Some(bin_dir.clone()),
            prefix: None,
            source_dir: Some(source),
            no_modify_path: false,
        };
        let report = install(&args, &env).unwrap();
        assert_eq!(report.bin_dir, bin_dir);
        let content = fs::read_to_string(&bashrc).unwrap();
        assert!(content.starts_with("export EXISTING=1\nalias ll='ls -l'\n\n"));
        assert!(content.contains("__frozen_core_bin='"));
        assert!(content.contains("'\\''quote'\\''"));
        assert!(content.contains(PATH_END));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn no_modify_path_never_touches_profile() {
        let root = temp_dir("nomod");
        let source = fake_build(&root);
        let env = fake_env(&root, "bash");
        let args = InstallArgs {
            bin_dir: None,
            prefix: Some(root.join("prefix")),
            source_dir: Some(source),
            no_modify_path: true,
        };
        let report = install(&args, &env).unwrap();
        assert_eq!(report.path_action, PathAction::SkippedByFlag);
        assert!(!env.home.as_ref().unwrap().join(".bashrc").exists());
        assert!(report
            .warnings
            .iter()
            .any(|w| w.contains("PATH was not modified")));
        assert_eq!(report.bin_dir, root.join("prefix/bin"));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn existing_path_requires_no_profile_change() {
        let root = temp_dir("onpath");
        let source = fake_build(&root);
        let mut env = fake_env(&root, "bash");
        let bin_dir = root.join("already/bin");
        env.current_path = Some(OsString::from(format!("/usr/bin:{}", bin_dir.display())));
        let args = InstallArgs {
            bin_dir: Some(bin_dir),
            prefix: None,
            source_dir: Some(source),
            no_modify_path: false,
        };
        let report = install(&args, &env).unwrap();
        assert_eq!(report.path_action, PathAction::AlreadyOnPath);
        assert!(!env.home.as_ref().unwrap().join(".bashrc").exists());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn fish_and_zsh_profiles_use_expected_files() {
        let root = temp_dir("shells");
        let source = fake_build(&root);
        let mut env = fake_env(&root, "fish");
        let args = InstallArgs {
            bin_dir: None,
            prefix: None,
            source_dir: Some(source.clone()),
            no_modify_path: false,
        };
        let report = install(&args, &env).unwrap();
        let fish_config = env.home.as_ref().unwrap().join(".config/fish/config.fish");
        assert!(
            matches!(report.path_action, PathAction::ProfileUpdated(ref p) if *p == fish_config)
        );
        let content = fs::read_to_string(&fish_config).unwrap();
        assert!(content.contains("fish_add_path --prepend --"));

        env.shell = Some("/bin/zsh".into());
        env.zdotdir = Some(root.join("zdot"));
        let report = install(&args, &env).unwrap();
        assert!(
            matches!(report.path_action, PathAction::ProfileUpdated(ref p) if *p == root.join("zdot/.zshrc"))
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn system_prefix_is_never_added_to_user_profile() {
        let root = temp_dir("system");
        let env = fake_env(&root, "bash");
        let args = InstallArgs {
            bin_dir: None,
            prefix: None,
            source_dir: None,
            no_modify_path: false,
        };
        let mut warnings = Vec::new();
        let action = manage_path(&args, &env, Path::new("/usr/local/bin"), &mut warnings).unwrap();
        assert_eq!(action, PathAction::SystemPathNotOnPath);
        assert!(warnings
            .iter()
            .any(|w| w.contains("not in the current PATH")));
        assert!(!env.home.as_ref().unwrap().join(".bashrc").exists());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn missing_artifacts_report_build_command() {
        let root = temp_dir("missing");
        let env = fake_env(&root, "bash");
        let args = InstallArgs {
            bin_dir: None,
            prefix: None,
            source_dir: Some(root.join("empty")),
            no_modify_path: true,
        };
        let error = install(&args, &env).unwrap_err();
        assert!(
            error.contains("cargo build --release --workspace --bins"),
            "{error}"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn parse_variants() {
        let parsed = InstallArgs::parse(&[
            "--bin-dir=/tmp/bin".into(),
            "--no-modify-path".into(),
            "--source-dir".into(),
            "/tmp/out".into(),
        ])
        .unwrap()
        .unwrap();
        assert_eq!(parsed.bin_dir, Some(PathBuf::from("/tmp/bin")));
        assert!(parsed.no_modify_path);
        assert_eq!(parsed.source_dir, Some(PathBuf::from("/tmp/out")));
        assert!(InstallArgs::parse(&["--help".into()]).unwrap().is_none());
        assert!(InstallArgs::parse(&["--what".into()]).is_err());
        assert!(InstallArgs::parse(&["--prefix".into()]).is_err());
    }
}
