//! Persistent daemon settings, stored in a user-owned TOML config file.
//!
//! The configuration contains subscription URLs and share links, so it is
//! written atomically with mode `0600` and secret values are redacted from
//! `Debug` output and error messages.

use std::collections::HashSet;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use frozen_proxy::control::VpnMode;
use frozen_proxy::profile;
use frozen_proxy::tun::{TunConfig, TunInbound};
use serde::{Deserialize, Serialize};
use url::Url;

pub const MAX_CONFIG_BYTES: u64 = 16 * 1024 * 1024;
pub const MAX_SUBSCRIPTIONS: usize = 64;
pub const MAX_MANUAL_PROFILES: usize = 512;
pub const MAX_NAME_CHARS: usize = 80;
pub const MAX_ID_LEN: usize = 64;
pub const MAX_SUBSCRIPTION_URL_LEN: usize = 4096;
pub const DEFAULT_LISTEN: &str = "127.0.0.1:1080";

const MAX_TOML_MESSAGE_CHARS: usize = 240;

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Editable settings for the TUN inbound.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TunSettings {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address: Option<IpAddr>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub netmask: Option<IpAddr>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub destination: Option<IpAddr>,
    pub mtu: u16,
    pub up: bool,
    pub tcp: bool,
    pub udp: bool,
    pub max_flows: usize,
    pub udp_replies: usize,
    pub stream_buffer: u32,
}

impl Default for TunSettings {
    fn default() -> Self {
        Self::from(&TunConfig::default())
    }
}

impl From<&TunConfig> for TunSettings {
    fn from(value: &TunConfig) -> Self {
        Self {
            name: value.name.clone(),
            address: value.address,
            netmask: value.netmask,
            destination: value.destination,
            mtu: value.mtu,
            up: value.up,
            tcp: value.tcp,
            udp: value.udp,
            max_flows: value.max_flows,
            udp_replies: value.udp_replies,
            stream_buffer: value.stream_buffer,
        }
    }
}

impl TunSettings {
    pub fn to_tun(&self) -> TunConfig {
        TunConfig {
            name: self.name.clone(),
            address: self.address,
            netmask: self.netmask,
            destination: self.destination,
            mtu: self.mtu,
            up: self.up,
            tcp: self.tcp,
            udp: self.udp,
            max_flows: self.max_flows,
            udp_replies: self.udp_replies,
            stream_buffer: self.stream_buffer,
        }
    }

    pub fn validate(&self) -> Result<TunConfig, String> {
        let config = self.to_tun();
        config
            .validate()
            .map_err(|error| format!("invalid [tun] configuration: {error}"))?;
        Ok(config)
    }
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SubscriptionEntry {
    #[serde(default)]
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub url: String,
}

impl fmt::Debug for SubscriptionEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SubscriptionEntry")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("url", &"[redacted]")
            .finish()
    }
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ProfileEntry {
    #[serde(default)]
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub link: String,
}

impl fmt::Debug for ProfileEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProfileEntry")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("link", &"[redacted]")
            .finish()
    }
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub mode: VpnMode,
    pub listen: SocketAddr,
    pub tun: TunSettings,
    pub subscriptions: Vec<SubscriptionEntry>,
    pub profiles: Vec<ProfileEntry>,
}

impl fmt::Debug for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Config")
            .field("mode", &self.mode)
            .field("listen", &self.listen)
            .field("tun", &self.tun)
            .field("subscriptions", &self.subscriptions)
            .field("profiles", &self.profiles)
            .finish()
    }
}

impl Default for Config {
    fn default() -> Self {
        Self {
            mode: VpnMode::Xray,
            listen: DEFAULT_LISTEN
                .parse()
                .expect("valid default listen address"),
            tun: TunSettings::default(),
            subscriptions: Vec::new(),
            profiles: Vec::new(),
        }
    }
}

impl Config {
    /// Default per-user configuration path.
    ///
    /// `FROZEN_CORE_CONFIG` overrides the location, followed by
    /// `$XDG_CONFIG_HOME/frozen-core/config.toml` and
    /// `$HOME/.config/frozen-core/config.toml`.
    pub fn default_path() -> Result<PathBuf, String> {
        if let Some(path) = std::env::var_os("FROZEN_CORE_CONFIG") {
            if !path.is_empty() {
                return Ok(PathBuf::from(path));
            }
        }
        if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME") {
            if !xdg.is_empty() {
                return Ok(PathBuf::from(xdg).join("frozen-core").join("config.toml"));
            }
        }
        if let Some(home) = std::env::var_os("HOME") {
            if !home.is_empty() {
                return Ok(PathBuf::from(home)
                    .join(".config")
                    .join("frozen-core")
                    .join("config.toml"));
            }
        }
        Err("cannot determine config path: set FROZEN_CORE_CONFIG, XDG_CONFIG_HOME or HOME"
            .to_string())
    }

    pub fn load(path: &Path, missing_ok: bool) -> Result<Self, String> {
        let mut file = match fs::File::open(path) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound && missing_ok => {
                return Ok(Self::default());
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Err(format!("config file not found: {}", path.display()));
            }
            Err(error) => {
                return Err(format!("cannot read config {}: {error}", path.display()));
            }
        };
        let mut bytes = Vec::new();
        (&mut file)
            .take(MAX_CONFIG_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(|error| format!("cannot read config {}: {error}", path.display()))?;
        if bytes.len() as u64 > MAX_CONFIG_BYTES {
            return Err(format!(
                "config {} is too large (limit {} bytes)",
                path.display(),
                MAX_CONFIG_BYTES
            ));
        }
        let text = std::str::from_utf8(&bytes)
            .map_err(|_| format!("config {} is not valid UTF-8", path.display()))?;
        Self::parse(text).map_err(|error| format!("invalid config {}: {error}", path.display()))
    }

    pub fn parse(text: &str) -> Result<Self, String> {
        let mut config: Config = toml::from_str(text).map_err(|error| {
            format!("TOML parse error: {}", sanitized_toml_error(text, &error))
        })?;
        config.normalize()?;
        Ok(config)
    }

    pub(crate) fn normalize(&mut self) -> Result<(), String> {
        self.tun.validate()?;

        if self.subscriptions.len() > MAX_SUBSCRIPTIONS {
            return Err(format!(
                "too many subscriptions (limit {MAX_SUBSCRIPTIONS})"
            ));
        }
        if self.profiles.len() > MAX_MANUAL_PROFILES {
            return Err(format!(
                "too many manual profiles (limit {MAX_MANUAL_PROFILES})"
            ));
        }

        let mut used = HashSet::new();
        for (index, entry) in self.subscriptions.iter().enumerate() {
            if !entry.id.is_empty() {
                validate_id(&entry.id, &format!("subscription #{}", index + 1))?;
                if !used.insert(entry.id.clone()) {
                    return Err(format!("duplicate subscription id: {}", entry.id));
                }
            }
        }
        for (index, entry) in self.profiles.iter().enumerate() {
            if !entry.id.is_empty() {
                validate_id(&entry.id, &format!("profile #{}", index + 1))?;
                if !used.insert(entry.id.clone()) {
                    return Err(format!("duplicate profile id: {}", entry.id));
                }
            }
        }

        for entry in &mut self.subscriptions {
            if entry.id.is_empty() {
                entry.id = next_id("sub", &used);
                used.insert(entry.id.clone());
            }
            entry.name = normalize_name(entry.name.take(), "subscription")?;
            let normalized = normalize_subscription_url(&entry.url)?;
            entry.url = normalized;
        }
        for entry in &mut self.profiles {
            if entry.id.is_empty() {
                entry.id = next_id("manual", &used);
                used.insert(entry.id.clone());
            }
            entry.name = normalize_name(entry.name.take(), "profile")?;
            entry.link = entry.link.trim().to_owned();
            profile::inspect_link(&entry.link)
                .map_err(|error| format!("invalid profile link: {error}"))?;
        }
        Ok(())
    }

    pub fn save(&self, path: &Path) -> Result<(), String> {
        let mut text = toml::to_string_pretty(self)
            .map_err(|_| "cannot encode configuration".to_string())?;
        if !text.ends_with('\n') {
            text.push('\n');
        }
        write_atomic_secret(path, text.as_bytes())
    }

    pub fn tun_config(&self) -> Result<TunConfig, String> {
        self.tun.validate()
    }
}

pub fn validate_id(id: &str, what: &str) -> Result<(), String> {
    if id.is_empty()
        || id.len() > MAX_ID_LEN
        || !id.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.')
        })
    {
        return Err(format!(
            "invalid {what} id (use 1-{MAX_ID_LEN} ASCII letters, digits, '.', '_' or '-')"
        ));
    }
    Ok(())
}

pub fn normalize_name(name: Option<String>, what: &str) -> Result<Option<String>, String> {
    match name {
        None => Ok(None),
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Err(format!("{what} name must not be empty"));
            }
            if trimmed.chars().count() > MAX_NAME_CHARS {
                return Err(format!(
                    "{what} name is too long (limit {MAX_NAME_CHARS} characters)"
                ));
            }
            if trimmed.chars().any(|ch| ch.is_control()) {
                return Err(format!("{what} name contains control characters"));
            }
            Ok(Some(trimmed.to_owned()))
        }
    }
}

/// Parses and validates a subscription URL, stripping any fragment.
pub fn subscription_url(raw: &str) -> Result<Url, String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Err("subscription URL is empty".into());
    }
    if raw.len() > MAX_SUBSCRIPTION_URL_LEN {
        return Err(format!(
            "subscription URL is too long (limit {MAX_SUBSCRIPTION_URL_LEN} bytes)"
        ));
    }
    if raw.chars().any(|ch| ch.is_control() || ch.is_whitespace()) {
        return Err("subscription URL contains whitespace or control characters".into());
    }
    let mut url = Url::parse(raw).map_err(|_| "invalid subscription URL".to_string())?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err("subscription URL must use http or https".into());
    }
    if url.host_str().is_none() {
        return Err("subscription URL is missing a host".into());
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("subscription URL must not contain credentials".into());
    }
    url.set_fragment(None);
    Ok(url)
}

pub fn normalize_subscription_url(raw: &str) -> Result<String, String> {
    Ok(subscription_url(raw)?.to_string())
}

/// Redacts path, query and userinfo from a subscription URL for display.
pub fn redact_subscription_url(raw: &str) -> String {
    match Url::parse(raw) {
        Ok(url) => match url.host_str() {
            Some(host) => {
                let mut out = format!("{}://{}", url.scheme(), host);
                if let Some(port) = url.port() {
                    out.push(':');
                    out.push_str(&port.to_string());
                }
                out.push_str("/…");
                out
            }
            None => "subscription URL".into(),
        },
        Err(_) => "subscription URL".into(),
    }
}

pub fn next_id(prefix: &str, used: &HashSet<String>) -> String {
    for number in 1..=u64::MAX {
        let candidate = format!("{prefix}-{number}");
        if !used.contains(&candidate) {
            return candidate;
        }
    }
    unreachable!("id space exhausted")
}

fn sanitized_toml_error(input: &str, error: &toml::de::Error) -> String {
    let mut message: String = error.message().chars().take(MAX_TOML_MESSAGE_CHARS).collect();
    if error.message().chars().count() > MAX_TOML_MESSAGE_CHARS {
        message.push('…');
    }
    if let Some(span) = error.span() {
        let start = span.start.min(input.len());
        let before = &input.as_bytes()[..start];
        let line = before.iter().filter(|&&byte| byte == b'\n').count() + 1;
        let line_start = before
            .iter()
            .rposition(|&byte| byte == b'\n')
            .map(|pos| pos + 1)
            .unwrap_or(0);
        let column = start - line_start + 1;
        return format!("line {line}, column {column}: {message}");
    }
    message
}

fn write_atomic_secret(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .ok_or_else(|| "config path has no parent directory".to_string())?;
    let created_parent = !parent.exists();
    fs::create_dir_all(parent)
        .map_err(|error| format!("cannot create config directory {}: {error}", parent.display()))?;
    if created_parent {
        fs::set_permissions(parent, fs::Permissions::from_mode(0o700))
            .map_err(|error| format!("cannot restrict config directory {}: {error}", parent.display()))?;
    }
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| "config file name must be valid UTF-8".to_string())?;
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|value| value.as_nanos())
        .unwrap_or(0);
    let mut last_error = None;
    for _ in 0..8 {
        let counter = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let temp = parent.join(format!(
            ".{file_name}.tmp-{}-{nanos}-{counter}",
            std::process::id()
        ));
        let mut file = match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temp)
        {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                last_error = Some(error);
                continue;
            }
            Err(error) => {
                return Err(format!("cannot create config temp file: {error}"));
            }
        };
        let result = (|| -> std::io::Result<()> {
            file.write_all(bytes)?;
            file.sync_all()?;
            fs::set_permissions(&temp, fs::Permissions::from_mode(0o600))?;
            drop(file);
            fs::rename(&temp, path)
        })();
        if let Err(error) = result {
            let _ = fs::remove_file(&temp);
            return Err(format!("cannot write config {}: {error}", path.display()));
        }
        return Ok(());
    }
    Err(format!(
        "cannot create config temp file: {}",
        last_error
            .map(|error| error.to_string())
            .unwrap_or_else(|| "unknown error".into())
    ))
}

/// Verifies that TUN settings accepted by the config can build a handler.
pub fn validate_tun_settings(settings: &TunSettings) -> Result<TunConfig, String> {
    let config = settings.validate()?;
    TunInbound::new(config.clone()).map_err(|error| format!("invalid [tun] configuration: {error}"))?;
    Ok(config)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_path(name: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "frozen-core-config-{name}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir.join("config.toml")
    }

    #[test]
    fn defaults_and_partial_toml_parse() {
        let defaults = Config::default();
        assert_eq!(defaults.mode, VpnMode::Xray);
        assert_eq!(defaults.listen.to_string(), "127.0.0.1:1080");
        assert!(defaults.subscriptions.is_empty() && defaults.profiles.is_empty());

        let config = Config::parse(
            r#"
mode = "tun"
listen = "127.0.0.1:1088"
[tun]
mtu = 1400
address = "198.18.0.1"
netmask = "255.255.255.0"

[[subscriptions]]
name = "Provider"
url = "https://example.com/sub?token=supersecret"

[[profiles]]
name = "My node"
link = "vless://11111111-2222-3333-4444-555555555555@example.org:443?security=tls#Node"
"#,
        )
        .unwrap();
        assert_eq!(config.mode, VpnMode::Tun);
        assert_eq!(config.listen.to_string(), "127.0.0.1:1088");
        assert_eq!(config.tun.mtu, 1400);
        assert_eq!(config.tun.max_flows, 512);
        assert_eq!(config.subscriptions[0].id, "sub-1");
        assert_eq!(config.profiles[0].id, "manual-1");
        let debug = format!("{config:?}");
        assert!(!debug.contains("supersecret"), "{debug}");
        assert!(!debug.contains("11111111-2222"), "{debug}");
    }

    #[test]
    fn invalid_config_errors_are_clear_and_never_echo_secrets() {
        let secret = "https://example.com/sub?token=TOP-SECRET-TOKEN";
        let error = Config::parse(&format!("[[subscriptions]]\nurl = \"{secret}\"\nname = \n")).unwrap_err();
        assert!(!error.contains("TOP-SECRET-TOKEN"), "{error}");

        let error = Config::parse(&format!("[[profiles]]\nlink = \"vless://TOP-SECRET-ID@example.com:443?security=nope\"\n")).unwrap_err();
        assert!(!error.contains("TOP-SECRET-ID"), "{error}");
        assert!(error.contains("invalid profile link"), "{error}");

        let error = Config::parse("[[subscriptions]]\nurl = \"ftp://example.com/sub\"\n").unwrap_err();
        assert!(error.contains("http or https"), "{error}");
        let error = Config::parse("[[subscriptions]]\nurl = \"https://user:pw@example.com/sub\"\n").unwrap_err();
        assert!(!error.contains("pw"), "{error}");
        assert!(error.contains("credentials"), "{error}");

        let error = Config::parse("mode = \"wireguard\"\n").unwrap_err();
        assert!(!error.contains("wireguard"), "{error}");
    }

    #[test]
    fn duplicate_ids_and_tun_errors_are_rejected() {
        let link = "vless://11111111-2222-3333-4444-555555555555@example.org:443?security=tls#Node";
        let config = format!(
            "[[profiles]]\nid = \"same\"\nlink = \"{link}\"\n[[profiles]]\nid = \"same\"\nlink = \"{link}\"\n"
        );
        let error = Config::parse(&config).unwrap_err();
        assert!(error.contains("duplicate profile id"), "{error}");

        let error = Config::parse("[tun]\nmtu = 100\n").unwrap_err();
        assert!(error.contains("invalid [tun]"), "{error}");
        let error = Config::parse("unknown_key = 1\n").unwrap_err();
        assert!(error.contains("unknown field"), "{error}");
    }

    #[test]
    fn save_is_atomic_private_and_roundtrips() {
        let path = temp_path("save");
        let mut config = Config::default();
        config.mode = VpnMode::Tun;
        config
            .profiles
            .push(ProfileEntry {
                id: "manual-1".into(),
                name: Some("Node".into()),
                link: "vless://11111111-2222-3333-4444-555555555555@example.org:443?security=tls#Node".into(),
            });
        config
            .subscriptions
            .push(SubscriptionEntry {
                id: "sub-1".into(),
                name: Some("Sub".into()),
                url: "https://example.com/sub?token=SECRET".into(),
            });
        config.save(&path).unwrap();
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let text = fs::read_to_string(&path).unwrap();
        assert!(text.contains("SECRET"), "config must persist the URL: {text}");
        let loaded = Config::load(&path, false).unwrap();
        assert_eq!(loaded, config);

        assert!(!Config::load(&path.with_file_name("missing.toml"), false).is_ok());
        assert_eq!(
            Config::load(&path.with_file_name("missing.toml"), true).unwrap(),
            Config::default()
        );
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn subscription_url_redaction_hides_tokens() {
        let display = redact_subscription_url("https://user:pw@example.com:8443/api?token=SECRET#frag");
        assert_eq!(display, "https://example.com:8443/…");
        assert!(!display.contains("SECRET") && !display.contains("pw"));
        let normalized = normalize_subscription_url("https://example.com/sub?token=x#frag").unwrap();
        assert!(!normalized.contains("frag"));
        assert!(normalize_subscription_url("http://localhost:8080/sub").is_ok());
        assert!(normalize_subscription_url("not a url").is_err());
    }
}
