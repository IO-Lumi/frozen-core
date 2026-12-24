//! Daemon-side VPN state: configuration, subscriptions, profiles and ingress.
//!
//! [`VpnManager`] owns the persisted config, fetches subscriptions in bounded
//! background tasks, registers profile outbounds with the engine, and opens
//! or closes the local ingress (Xray-compatible mixed proxy or TUN). All
//! mutations are serialized, and secrets never appear in errors or snapshots.

use std::collections::HashSet;
use std::fmt::Write as _;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use frozen_proxy::control::{
    snapshot_with_vpn, ControlHandler, ControlRequest, ControlResponse, ControlSnapshot,
    ProfileSnapshot, SubscriptionSnapshot, SubscriptionStatus, VpnMode, VpnSnapshot,
};
use frozen_proxy::engine::Engine;
use frozen_proxy::inbound::mixed::MixedInbound;
use frozen_proxy::outbound::{Outbound, Resolver, SystemResolver};
use frozen_proxy::profile;
use frozen_proxy::router::StaticRouter;
use frozen_proxy::tun::TunInbound;
use sha2::{Digest, Sha256};

use crate::config::{self, Config, ProfileEntry, SubscriptionEntry};
use crate::subscription::SubscriptionFetcher;

pub const DIRECT_TAG: &str = "direct";
pub const MIXED_INBOUND_TAG: &str = "mixed-in";
pub const TUN_INBOUND_TAG: &str = "tun-in";
const PROFILE_TAG_PREFIX: &str = "vpn-";
const MAX_ERROR_CHARS: usize = 200;

#[derive(Clone)]
struct ProfileRecord {
    id: String,
    name: String,
    protocol: &'static str,
    source: String,
    subscription_id: Option<String>,
    link: String,
    outbound_tag: String,
}

impl ProfileRecord {
    fn snapshot(&self) -> ProfileSnapshot {
        ProfileSnapshot {
            id: self.id.clone(),
            name: self.name.clone(),
            protocol: self.protocol.to_string(),
            source: self.source.clone(),
            subscription_id: self.subscription_id.clone(),
        }
    }
}

struct SubscriptionState {
    id: String,
    name: String,
    url: String,
    display_url: String,
    status: SubscriptionStatus,
    error: Option<String>,
    profiles: Vec<ProfileRecord>,
}

#[derive(Clone)]
struct ActiveInbound {
    tag: String,
}

struct State {
    config: Config,
    manual: Vec<ProfileRecord>,
    subscriptions: Vec<SubscriptionState>,
    active_profile: Option<String>,
    active_inbound: Option<ActiveInbound>,
}

impl State {
    fn all_profiles(&self) -> impl Iterator<Item = &ProfileRecord> {
        self.manual
            .iter()
            .chain(self.subscriptions.iter().flat_map(|sub| sub.profiles.iter()))
    }

    fn find_profile(&self, id: &str) -> Option<&ProfileRecord> {
        self.all_profiles().find(|profile| profile.id == id)
    }

    fn find_profile_by_tag(&self, tag: &str) -> Option<&ProfileRecord> {
        self.all_profiles()
            .find(|profile| profile.outbound_tag == tag)
    }
}

struct BuiltProfile {
    record: ProfileRecord,
    outbound: Arc<dyn Outbound>,
}

/// Owns configuration and VPN runtime state for the daemon.
pub struct VpnManager {
    engine: Arc<Engine>,
    router: Arc<StaticRouter>,
    config_path: PathBuf,
    listen: SocketAddr,
    allow_inbound: bool,
    resolver: Arc<dyn Resolver>,
    fetcher: Arc<dyn SubscriptionFetcher>,
    state: Mutex<State>,
    ops: tokio::sync::Mutex<()>,
    refresh_gate: tokio::sync::Mutex<()>,
}

impl VpnManager {
    /// Loads manual profile outbounds into `engine` and returns the manager.
    ///
    /// Subscriptions are fetched separately via [`Self::refresh_subscriptions`]
    /// or [`Self::spawn_initial_refresh`]; no network I/O happens here.
    pub fn new(
        engine: Arc<Engine>,
        router: Arc<StaticRouter>,
        config_path: PathBuf,
        mut config: Config,
        listen_override: Option<SocketAddr>,
        allow_inbound: bool,
        fetcher: Arc<dyn SubscriptionFetcher>,
    ) -> Result<Arc<Self>, String> {
        config.normalize()?;
        let listen = listen_override.unwrap_or(config.listen);
        let resolver: Arc<dyn Resolver> = Arc::new(SystemResolver);

        let mut manual = Vec::new();
        let mut added: Vec<String> = Vec::new();
        for entry in &config.profiles {
            let link = entry.link.clone();
            let info = profile::inspect_link(&link).map_err(|error| {
                format!(
                    "profile '{}' is invalid: {error}",
                    config_profile_label(entry)
                )
            })?;
            let name = entry.name.clone().unwrap_or_else(|| info.name.clone());
            let tag = profile_tag(&entry.id);
            let outbound = match profile::build_outbound(tag.clone(), &link, resolver.clone()) {
                Ok(outbound) => outbound,
                Err(error) => {
                    for tag in &added {
                        engine.outbounds.remove(tag);
                    }
                    return Err(format!("profile '{}' is invalid: {error}", name));
                }
            };
            if let Err(error) = engine.outbounds.add(outbound) {
                for tag in &added {
                    engine.outbounds.remove(tag);
                }
                return Err(format!("cannot register profile '{}': {error}", name));
            }
            added.push(tag.clone());
            manual.push(ProfileRecord {
                id: entry.id.clone(),
                name,
                protocol: info.protocol,
                source: "manual".to_string(),
                subscription_id: None,
                link,
                outbound_tag: tag,
            });
        }

        let subscriptions = config
            .subscriptions
            .iter()
            .map(|entry| SubscriptionState {
                id: entry.id.clone(),
                name: subscription_name(entry),
                url: entry.url.clone(),
                display_url: config::redact_subscription_url(&entry.url),
                status: SubscriptionStatus::Loading,
                error: None,
                profiles: Vec::new(),
            })
            .collect();

        Ok(Arc::new(Self {
            engine,
            router,
            config_path,
            listen,
            allow_inbound,
            resolver,
            fetcher,
            state: Mutex::new(State {
                config,
                manual,
                subscriptions,
                active_profile: None,
                active_inbound: None,
            }),
            ops: tokio::sync::Mutex::new(()),
            refresh_gate: tokio::sync::Mutex::new(()),
        }))
    }

    pub fn config_path(&self) -> &PathBuf {
        &self.config_path
    }

    pub fn listen(&self) -> SocketAddr {
        self.listen
    }

    /// Starts an asynchronous refresh if the config contains subscriptions.
    pub fn spawn_initial_refresh(self: &Arc<Self>) -> Option<tokio::task::JoinHandle<()>> {
        let has_subscriptions = !self.state.lock().unwrap().subscriptions.is_empty();
        if !has_subscriptions {
            return None;
        }
        let manager = Arc::clone(self);
        Some(tokio::spawn(async move {
            let _ = manager.refresh_subscriptions().await;
        }))
    }

    /// Builds a snapshot including engine state and VPN state.
    pub fn snapshot(&self) -> ControlSnapshot {
        let vpn = {
            let state = self.state.lock().unwrap();
            let mut profiles = Vec::new();
            for record in &state.manual {
                profiles.push(record.snapshot());
            }
            let mut subscriptions = Vec::with_capacity(state.subscriptions.len());
            for sub in &state.subscriptions {
                for record in &sub.profiles {
                    profiles.push(record.snapshot());
                }
                subscriptions.push(SubscriptionSnapshot {
                    id: sub.id.clone(),
                    name: sub.name.clone(),
                    display_url: sub.display_url.clone(),
                    status: sub.status,
                    profile_count: sub.profiles.len(),
                    error: sub.error.clone(),
                });
            }
            VpnSnapshot {
                config_path: Some(self.config_path.display().to_string()),
                mode: state.config.mode,
                active_profile: state.active_profile.clone(),
                profiles,
                subscriptions,
            }
        };
        snapshot_with_vpn(self.engine.as_ref(), &self.router.current(), vpn)
    }

    /// Adds a manual share-link profile and persists it to the config file.
    pub async fn add_profile(&self, raw_link: &str) -> Result<(), String> {
        let link = raw_link.trim();
        if link.is_empty() {
            return Err("profile link is empty".into());
        }
        if link.len() > profile::MAX_LINK_LEN {
            return Err("profile link is too long".into());
        }
        let info = profile::inspect_link(link).map_err(|error| error.to_string())?;
        let _ops = self.ops.lock().await;
        {
            let state = self.state.lock().unwrap();
            if state.all_profiles().any(|profile| profile.link == link) {
                return Err("profile already exists".into());
            }
        }

        let mut new_config = self.state.lock().unwrap().config.clone();
        new_config.profiles.push(ProfileEntry {
            id: String::new(),
            name: None,
            link: link.to_owned(),
        });
        new_config.normalize()?;
        let id = new_config
            .profiles
            .last()
            .map(|entry| entry.id.clone())
            .ok_or_else(|| "cannot assign profile id".to_string())?;
        let tag = profile_tag(&id);
        let outbound = profile::build_outbound(tag.clone(), link, self.resolver.clone())
            .map_err(|error| format!("invalid profile: {error}"))?;
        self.engine
            .outbounds
            .add(outbound)
            .map_err(|error| format!("cannot register profile: {error}"))?;
        if let Err(error) = new_config.save(&self.config_path) {
            self.engine.outbounds.remove(&tag);
            return Err(error);
        }

        let record = ProfileRecord {
            id,
            name: info.name,
            protocol: info.protocol,
            source: "manual".to_string(),
            subscription_id: None,
            link: link.to_owned(),
            outbound_tag: tag,
        };
        let mut state = self.state.lock().unwrap();
        state.config = new_config;
        state.manual.push(record);
        Ok(())
    }

    /// Fetches, parses and persists a new subscription.
    pub async fn add_subscription(&self, raw_url: &str) -> Result<(), String> {
        let url = config::subscription_url(raw_url)?;
        let normalized = url.to_string();
        if self
            .state
            .lock()
            .unwrap()
            .subscriptions
            .iter()
            .any(|sub| sub.url == normalized)
        {
            return Err("subscription already exists".into());
        }

        let bytes = self.fetcher.fetch(&normalized).await?;
        let parsed = profile::parse_subscription(&bytes).map_err(|error| error.to_string())?;

        let _ops = self.ops.lock().await;
        if self
            .state
            .lock()
            .unwrap()
            .subscriptions
            .iter()
            .any(|sub| sub.url == normalized)
        {
            return Err("subscription already exists".into());
        }

        let mut new_config = self.state.lock().unwrap().config.clone();
        let host_name = url
            .host_str()
            .map(|host| host.chars().take(config::MAX_NAME_CHARS).collect::<String>())
            .unwrap_or_else(|| "Subscription".to_string());
        let name = config::normalize_name(Some(host_name), "subscription")?;
        new_config.subscriptions.push(SubscriptionEntry {
            id: String::new(),
            name,
            url: normalized.clone(),
        });
        new_config.normalize()?;
        let entry = new_config
            .subscriptions
            .last()
            .ok_or_else(|| "cannot assign subscription id".to_string())?;
        let sub_id = entry.id.clone();
        let sub_name = subscription_name(entry);

        let built = self.build_subscription_profiles(&sub_id, &sub_name, &parsed.profiles);
        if built.is_empty() {
            return Err("subscription contains no usable profiles".into());
        }
        let mut added: Vec<String> = Vec::new();
        for profile in &built {
            if let Err(error) = self.engine.outbounds.add(profile.outbound.clone()) {
                for tag in &added {
                    self.engine.outbounds.remove(tag);
                }
                return Err(format!("cannot register subscription profile: {error}"));
            }
            added.push(profile.record.outbound_tag.clone());
        }
        if let Err(error) = new_config.save(&self.config_path) {
            for tag in &added {
                self.engine.outbounds.remove(tag);
            }
            return Err(error);
        }

        let profiles: Vec<ProfileRecord> =
            built.into_iter().map(|profile| profile.record).collect();
        let subscription = SubscriptionState {
            id: sub_id,
            name: sub_name,
            url: normalized.clone(),
            display_url: config::redact_subscription_url(&normalized),
            status: SubscriptionStatus::Ready,
            error: None,
            profiles,
        };
        let mut state = self.state.lock().unwrap();
        state.config = new_config;
        state.subscriptions.push(subscription);
        Ok(())
    }

    /// Refreshes every configured subscription concurrently.
    pub async fn refresh_subscriptions(&self) -> Result<(), String> {
        let _gate = self.refresh_gate.lock().await;
        let targets: Vec<(String, String)> = {
            let mut state = self.state.lock().unwrap();
            let targets = state
                .subscriptions
                .iter()
                .map(|sub| (sub.id.clone(), sub.url.clone()))
                .collect::<Vec<_>>();
            for sub in &mut state.subscriptions {
                sub.status = SubscriptionStatus::Loading;
                sub.error = None;
            }
            targets
        };
        if targets.is_empty() {
            return Ok(());
        }

        let mut tasks = tokio::task::JoinSet::new();
        for (id, url) in targets {
            let fetcher = self.fetcher.clone();
            tasks.spawn(async move { (id, fetcher.fetch(&url).await) });
        }
        let mut results = Vec::new();
        while let Some(joined) = tasks.join_next().await {
            if let Ok((id, result)) = joined {
                results.push((id, result));
            }
        }

        let _ops = self.ops.lock().await;
        for (id, result) in results {
            self.apply_refresh_locked(&id, result).await;
        }
        // Any subscription whose fetch task failed unexpectedly is not left loading.
        let mut state = self.state.lock().unwrap();
        for sub in &mut state.subscriptions {
            if sub.status == SubscriptionStatus::Loading {
                sub.status = SubscriptionStatus::Error;
                sub.error = Some("subscription refresh failed".into());
            }
        }
        Ok(())
    }

    async fn apply_refresh_locked(&self, sub_id: &str, result: Result<Vec<u8>, String>) {
        let (source, old_records) = {
            let state = self.state.lock().unwrap();
            let Some(sub) = state.subscriptions.iter().find(|sub| sub.id == sub_id) else {
                return;
            };
            (sub.name.clone(), sub.profiles.clone())
        };

        let parsed = match result {
            Ok(bytes) => match profile::parse_subscription(&bytes) {
                Ok(parsed) => parsed,
                Err(error) => {
                    self.set_subscription_error(sub_id, error.to_string());
                    return;
                }
            },
            Err(error) => {
                self.set_subscription_error(sub_id, error);
                return;
            }
        };
        let built = self.build_subscription_profiles(sub_id, &source, &parsed.profiles);
        if built.is_empty() {
            self.set_subscription_error(sub_id, "subscription contains no usable profiles".into());
            return;
        }

        // Remove the previous outbounds and register the refreshed ones.
        for record in &old_records {
            self.engine.outbounds.remove(&record.outbound_tag);
        }
        let mut added: Vec<String> = Vec::new();
        let mut failed = None;
        for profile in &built {
            match self.engine.outbounds.add(profile.outbound.clone()) {
                Ok(()) => added.push(profile.record.outbound_tag.clone()),
                Err(error) => {
                    failed = Some(error.to_string());
                    break;
                }
            }
        }
        if let Some(error) = failed {
            for tag in &added {
                self.engine.outbounds.remove(tag);
            }
            // Best-effort restore of the previous outbounds so active traffic keeps working.
            for record in &old_records {
                if let Ok(outbound) = profile::build_outbound(
                    record.outbound_tag.clone(),
                    &record.link,
                    self.resolver.clone(),
                ) {
                    let _ = self.engine.outbounds.add(outbound);
                }
            }
            self.set_subscription_error(sub_id, format!("cannot register profile: {error}"));
            return;
        }

        let new_records: Vec<ProfileRecord> =
            built.into_iter().map(|profile| profile.record).collect();
        let active_missing = {
            let mut state = self.state.lock().unwrap();
            let Some(sub) = state
                .subscriptions
                .iter_mut()
                .find(|sub| sub.id == sub_id)
            else {
                return;
            };
            sub.profiles = new_records;
            sub.status = SubscriptionStatus::Ready;
            sub.error = None;
            state
                .active_profile
                .as_deref()
                .is_some_and(|id| state.find_profile(id).is_none())
        };
        if active_missing {
            self.close_vpn_locked().await;
        }
    }

    fn set_subscription_error(&self, sub_id: &str, message: String) {
        let mut state = self.state.lock().unwrap();
        if let Some(sub) = state.subscriptions.iter_mut().find(|sub| sub.id == sub_id) {
            sub.status = SubscriptionStatus::Error;
            sub.error = Some(clamp_error(&message));
        }
    }

    fn build_subscription_profiles(
        &self,
        subscription_id: &str,
        source: &str,
        parsed: &[profile::SubscriptionProfile],
    ) -> Vec<BuiltProfile> {
        let mut used = HashSet::new();
        let mut built = Vec::new();
        for profile in parsed {
            let id = subscription_profile_id(subscription_id, profile.link(), &mut used);
            let tag = profile_tag(&id);
            let Ok(outbound) =
                profile::build_outbound(tag.clone(), profile.link(), self.resolver.clone())
            else {
                continue;
            };
            built.push(BuiltProfile {
                record: ProfileRecord {
                    id,
                    name: profile.info.name.clone(),
                    protocol: profile.info.protocol,
                    source: source.to_string(),
                    subscription_id: Some(subscription_id.to_string()),
                    link: profile.link().to_owned(),
                    outbound_tag: tag,
                },
                outbound,
            });
        }
        built
    }

    /// Opens the selected profile, starting the configured ingress if needed.
    pub async fn activate_profile(&self, id: &str) -> Result<(), String> {
        if id.is_empty() || id.len() > 256 {
            return Err("invalid profile id".into());
        }
        let _ops = self.ops.lock().await;
        let Some(record) = self.state.lock().unwrap().find_profile(id).cloned() else {
            return Err("profile not found".into());
        };

        if self.engine.outbounds.get(&record.outbound_tag).is_err() {
            let outbound =
                profile::build_outbound(record.outbound_tag.clone(), &record.link, self.resolver.clone())
                    .map_err(|error| format!("profile '{}' cannot be built: {error}", record.name))?;
            self.engine
                .outbounds
                .add(outbound)
                .map_err(|error| format!("cannot register profile '{}': {error}", record.name))?;
        }

        let (has_inbound, mode) = {
            let state = self.state.lock().unwrap();
            (
                state.active_inbound.is_some(),
                state.config.mode,
            )
        };
        let new_ingress = if has_inbound {
            None
        } else {
            Some(self.start_ingress(mode).await?)
        };

        let mut state = self.state.lock().unwrap();
        if let Some(ingress) = new_ingress {
            state.active_inbound = Some(ingress);
        }
        state.active_profile = Some(id.to_string());
        drop(state);
        self.router.select(&record.outbound_tag);
        Ok(())
    }

    /// Closes the active VPN and routes traffic directly again.
    pub async fn close_vpn(&self) -> Result<(), String> {
        let _ops = self.ops.lock().await;
        self.close_vpn_locked().await;
        Ok(())
    }

    async fn close_vpn_locked(&self) {
        let inbound = {
            let mut state = self.state.lock().unwrap();
            state.active_profile = None;
            state.active_inbound.take()
        };
        self.router.select(DIRECT_TAG);
        if let Some(inbound) = inbound {
            self.engine.inbounds.stop(&inbound.tag).await;
        }
    }

    /// Persists and applies the ingress mode. When a VPN is open the new
    /// ingress is started before the previous one is stopped; a failure leaves
    /// the previous mode and ingress untouched.
    pub async fn set_mode(&self, mode: VpnMode) -> Result<(), String> {
        let _ops = self.ops.lock().await;
        let (current_mode, active_inbound) = {
            let state = self.state.lock().unwrap();
            (state.config.mode, state.active_inbound.clone())
        };
        if current_mode == mode {
            return Ok(());
        }

        if let Some(old) = active_inbound {
            let new_ingress = self.start_ingress(mode).await?;
            let new_config = {
                let state = self.state.lock().unwrap();
                let mut config = state.config.clone();
                config.mode = mode;
                config
            };
            if let Err(error) = new_config.save(&self.config_path) {
                self.engine.inbounds.stop(&new_ingress.tag).await;
                return Err(error);
            }
            if old.tag != new_ingress.tag {
                self.engine.inbounds.stop(&old.tag).await;
            }
            let mut state = self.state.lock().unwrap();
            state.config.mode = mode;
            state.active_inbound = Some(new_ingress);
        } else {
            let new_config = {
                let state = self.state.lock().unwrap();
                let mut config = state.config.clone();
                config.mode = mode;
                config
            };
            new_config.save(&self.config_path)?;
            self.state.lock().unwrap().config.mode = mode;
        }
        Ok(())
    }

    async fn start_ingress(&self, mode: VpnMode) -> Result<ActiveInbound, String> {
        if !self.allow_inbound {
            return Err("proxy inbounds are disabled by --no-inbound".into());
        }
        match mode {
            VpnMode::Xray => {
                let info = self
                    .engine
                    .inbounds
                    .start(
                        &self.engine,
                        MIXED_INBOUND_TAG,
                        self.listen,
                        Arc::new(MixedInbound::default()),
                    )
                    .await
                    .map_err(|error| {
                        format!(
                            "cannot start Xray/mixed proxy on {}: {error}",
                            self.listen
                        )
                    })?;
                Ok(ActiveInbound {
                    tag: info.tag.to_string(),
                })
            }
            VpnMode::Tun => {
                let tun_config = {
                    let state = self.state.lock().unwrap();
                    state.config.tun_config()?
                };
                let handler = TunInbound::new(tun_config)
                    .map_err(|error| format!("cannot configure TUN inbound: {error}"))?;
                let info = self
                    .engine
                    .inbounds
                    .start_tun(&self.engine, TUN_INBOUND_TAG, Arc::new(handler))
                    .await
                    .map_err(|error| format!("cannot open TUN device: {error}"))?;
                Ok(ActiveInbound {
                    tag: info.tag.to_string(),
                })
            }
        }
    }

    async fn handle_set_outbound(&self, tag: &str) -> ControlResponse {
        if tag.is_empty() || tag.len() > 256 {
            return ControlResponse::err("invalid outbound tag");
        }
        if self.engine.outbounds.get(tag).is_err() {
            return ControlResponse::err(format!("unknown outbound: {tag}"));
        }
        if tag == DIRECT_TAG {
            return match self.close_vpn().await {
                Ok(()) => ControlResponse::ok(self.snapshot()),
                Err(error) => ControlResponse::err(error),
            };
        }
        let profile_id = {
            let state = self.state.lock().unwrap();
            state
                .find_profile_by_tag(tag)
                .map(|profile| profile.id.clone())
        };
        if let Some(id) = profile_id {
            return match self.activate_profile(&id).await {
                Ok(()) => ControlResponse::ok(self.snapshot()),
                Err(error) => ControlResponse::err(error),
            };
        }
        // Engine-owned outbound not managed as a VPN profile: switch directly.
        self.router.select(tag);
        ControlResponse::ok(self.snapshot())
    }
}

#[async_trait]
impl ControlHandler for VpnManager {
    async fn handle(
        &self,
        request: ControlRequest,
        engine: &Arc<Engine>,
        _router: &Arc<StaticRouter>,
    ) -> ControlResponse {
        match request {
            ControlRequest::Snapshot => ControlResponse::ok(self.snapshot()),
            ControlRequest::SetOutbound { tag } => self.handle_set_outbound(&tag).await,
            ControlRequest::CloseConnection { id } => {
                if engine.connections.close(id) {
                    ControlResponse::ok(self.snapshot())
                } else {
                    ControlResponse::err("connection not found")
                }
            }
            ControlRequest::ActivateProfile { id } => {
                result_response(self.activate_profile(&id).await, || self.snapshot())
            }
            ControlRequest::CloseVpn => {
                result_response(self.close_vpn().await, || self.snapshot())
            }
            ControlRequest::SetMode { mode } => {
                result_response(self.set_mode(mode).await, || self.snapshot())
            }
            ControlRequest::AddSubscription { url } => {
                result_response(self.add_subscription(&url).await, || self.snapshot())
            }
            ControlRequest::AddProfile { link } => {
                result_response(self.add_profile(&link).await, || self.snapshot())
            }
            ControlRequest::RefreshSubscriptions => {
                result_response(self.refresh_subscriptions().await, || self.snapshot())
            }
        }
    }
}

fn result_response(
    result: Result<(), String>,
    snapshot: impl FnOnce() -> ControlSnapshot,
) -> ControlResponse {
    match result {
        Ok(()) => ControlResponse::ok(snapshot()),
        Err(error) => ControlResponse::err(error),
    }
}

fn profile_tag(id: &str) -> String {
    format!("{PROFILE_TAG_PREFIX}{id}")
}

fn subscription_profile_id(
    subscription_id: &str,
    link: &str,
    used: &mut HashSet<String>,
) -> String {
    let digest = Sha256::digest(link.as_bytes());
    let mut hash = String::with_capacity(16);
    for byte in &digest[..8] {
        let _ = write!(hash, "{byte:02x}");
    }
    let base = format!("{subscription_id}/{hash}");
    if used.insert(base.clone()) {
        return base;
    }
    for suffix in 2u64.. {
        let candidate = format!("{base}-{suffix}");
        if used.insert(candidate.clone()) {
            return candidate;
        }
    }
    unreachable!("profile id space exhausted")
}

fn subscription_name(entry: &SubscriptionEntry) -> String {
    entry
        .name
        .clone()
        .or_else(|| {
            url::Url::parse(&entry.url)
                .ok()
                .and_then(|url| url.host_str().map(str::to_owned))
        })
        .unwrap_or_else(|| "Subscription".to_string())
}

fn config_profile_label(entry: &ProfileEntry) -> String {
    entry
        .name
        .clone()
        .unwrap_or_else(|| "profile".to_string())
}

fn clamp_error(message: &str) -> String {
    let cleaned: String = message
        .chars()
        .filter(|ch| !ch.is_control())
        .take(MAX_ERROR_CHARS)
        .collect();
    if cleaned.trim().is_empty() {
        "unknown error".into()
    } else {
        cleaned
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::TunSettings;
    use frozen_proxy::control::{ControlClient, ControlServer};
    use frozen_proxy::outbound::Direct;
    use std::collections::HashMap;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    const LINK_A: &str = "vless://11111111-2222-3333-4444-555555555555@example.org:443?security=tls&type=ws&path=%2Fws#Node%20A";
    const LINK_B: &str = "trojan://secret-password@example.net:443?sni=example.net#Node%20B";
    const LINK_C: &str = "vless://aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee@example.com:443?security=tls#Node%20C";

    #[derive(Default)]
    struct FakeFetcher {
        responses: Mutex<HashMap<String, Result<Vec<u8>, String>>>,
    }

    impl FakeFetcher {
    fn with(mut self, url: &str, result: Result<Vec<u8>, String>) -> Self {
            self.responses
                .lock()
                .unwrap()
                .insert(url.to_string(), result);
            self
        }

        fn set(&self, url: &str, result: Result<Vec<u8>, String>) {
            self.responses
                .lock()
                .unwrap()
                .insert(url.to_string(), result);
        }
    }

    #[async_trait]
    impl SubscriptionFetcher for FakeFetcher {
        async fn fetch(&self, url: &str) -> Result<Vec<u8>, String> {
            self.responses
                .lock()
                .unwrap()
                .get(url)
                .cloned()
                .unwrap_or_else(|| Err("unexpected URL".into()))
        }
    }

    struct TestEnv {
        dir: PathBuf,
        path: PathBuf,
        engine: Arc<Engine>,
        router: Arc<StaticRouter>,
        fetcher: Arc<FakeFetcher>,
        manager: Arc<VpnManager>,
    }

    impl TestEnv {
        fn new(name: &str, config: Config, fetcher: Arc<FakeFetcher>) -> Self {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let dir = std::env::temp_dir().join(format!(
                "frozen-core-vpn-{name}-{}-{nanos}",
                std::process::id()
            ));
            fs::create_dir_all(&dir).unwrap();
            let path = dir.join("config.toml");
            let router = Arc::new(StaticRouter::new(DIRECT_TAG));
            let engine = Engine::new(Default::default(), router.clone());
            engine
                .outbounds
                .add(Arc::new(Direct::new(
                    DIRECT_TAG,
                    Arc::new(SystemResolver),
                )))
                .unwrap();
            let manager =
                VpnManager::new(engine.clone(), router.clone(), path.clone(), config, None, true, fetcher.clone())
                    .unwrap();
            Self {
                dir,
                path,
                engine,
                router,
                fetcher,
                manager,
            }
        }

        fn config(&self) -> Config {
            Config::load(&self.path, false).unwrap_or_default()
        }
    }

    impl Drop for TestEnv {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    fn ephemeral_config() -> Config {
        let mut config = Config::default();
        config.listen = "127.0.0.1:0".parse().unwrap();
        config.tun = TunSettings::default();
        config
    }

    #[tokio::test]
    async fn add_profile_persists_and_opens_and_closes_xray_ingress() {
        let env = TestEnv::new("open", ephemeral_config(), Arc::new(FakeFetcher::default()));
        env.manager.add_profile(LINK_A).await.unwrap();
        let snapshot = env.manager.snapshot();
        assert_eq!(snapshot.vpn.profiles.len(), 1);
        assert_eq!(snapshot.vpn.profiles[0].name, "Node A");
        assert_eq!(snapshot.vpn.profiles[0].source, "manual");
        assert_eq!(snapshot.vpn.active_profile, None);
        assert!(snapshot.inbounds.is_empty());

        let saved = env.config();
        assert_eq!(saved.profiles.len(), 1);
        assert_eq!(saved.profiles[0].id, "manual-1");
        let text = fs::read_to_string(&env.path).unwrap();
        // Persisted config contains the link, snapshots and debug output do not.
        assert!(text.contains("11111111-2222"), "{text}");
        assert!(!format!("{:?}", snapshot.vpn).contains("11111111-2222"));
        assert!(!format!("{:?}", snapshot.vpn).contains("secret-password"));

        let duplicate = env.manager.add_profile(LINK_A).await.unwrap_err();
        assert!(duplicate.contains("already exists"), "{duplicate}");

        env.manager
            .activate_profile("manual-1")
            .await
            .unwrap();
        let snapshot = env.manager.snapshot();
        assert_eq!(snapshot.vpn.active_profile.as_deref(), Some("manual-1"));
        assert_eq!(snapshot.active_outbound, "vpn-manual-1");
        assert_eq!(snapshot.inbounds.len(), 1);
        assert_eq!(snapshot.inbounds[0].tag, MIXED_INBOUND_TAG);
        assert_eq!(snapshot.vpn.mode, VpnMode::Xray);

        env.manager.close_vpn().await.unwrap();
        let snapshot = env.manager.snapshot();
        assert_eq!(snapshot.vpn.active_profile, None);
        assert_eq!(snapshot.active_outbound, DIRECT_TAG);
        assert!(snapshot.inbounds.is_empty());
        assert_eq!(env.router.current().as_ref(), DIRECT_TAG);
    }

    #[tokio::test]
    async fn add_subscription_fetches_redacts_persists_and_switches_profiles() {
        let url = "https://sub.example.com/api/v1/client?token=TOP-SECRET";
        let fetcher = Arc::new(FakeFetcher::default().with(
            url,
            Ok(format!("{LINK_A}\n{LINK_B}\n").into_bytes()),
        ));
        let env = TestEnv::new("sub", ephemeral_config(), fetcher.clone());

        env.manager.add_subscription(url).await.unwrap();
        let snapshot = env.manager.snapshot();
        assert_eq!(snapshot.vpn.profiles.len(), 2);
        assert_eq!(snapshot.vpn.subscriptions.len(), 1);
        let sub = &snapshot.vpn.subscriptions[0];
        assert_eq!(sub.status, SubscriptionStatus::Ready);
        assert_eq!(sub.profile_count, 2);
        assert_eq!(sub.name, "sub.example.com");
        assert!(!sub.display_url.contains("TOP-SECRET"), "{}", sub.display_url);
        assert!(sub.display_url.contains("sub.example.com"), "{}", sub.display_url);
        let snapshot_debug = format!("{:?}", snapshot);
        assert!(!snapshot_debug.contains("TOP-SECRET"), "{snapshot_debug}");
        assert!(!snapshot_debug.contains("secret-password"), "{snapshot_debug}");

        let saved = env.config();
        assert_eq!(saved.subscriptions.len(), 1);
        assert_eq!(saved.subscriptions[0].url, url);
        assert!(saved.subscriptions[0].id.starts_with("sub-"));

        let id_a = snapshot.vpn.profiles[0].id.clone();
        let id_b = snapshot.vpn.profiles[1].id.clone();
        assert!(id_a.starts_with(&format!("{}/", saved.subscriptions[0].id)));
        env.manager.activate_profile(&id_a).await.unwrap();
        assert_eq!(
            env.manager.snapshot().vpn.active_profile.as_deref(),
            Some(id_a.as_str())
        );
        // Switching profile keeps the ingress open.
        env.manager.activate_profile(&id_b).await.unwrap();
        let snapshot = env.manager.snapshot();
        assert_eq!(snapshot.vpn.active_profile.as_deref(), Some(id_b.as_str()));
        assert_eq!(snapshot.inbounds.len(), 1);
        assert!(snapshot.active_outbound.starts_with("vpn-"));

        let failed = env.manager.add_subscription(url).await.unwrap_err();
        assert!(failed.contains("already exists"), "{failed}");
        let bad = env
            .manager
            .add_subscription("https://other.example/sub")
            .await
            .unwrap_err();
        assert_eq!(bad, "subscription request failed");
    }

    #[tokio::test]
    async fn refresh_keeps_old_profiles_on_error_and_closes_removed_active() {
        let url = "https://ok.example.com/sub";
        let fetcher = Arc::new(FakeFetcher::default().with(
            url,
            Ok(format!("{LINK_A}\n{LINK_B}\n").into_bytes()),
        ));
        let env = TestEnv::new("refresh", ephemeral_config(), fetcher.clone());
        env.manager.add_subscription(url).await.unwrap();
        let ids: Vec<_> = env
            .manager
            .snapshot()
            .vpn
            .profiles
            .iter()
            .map(|p| p.id.clone())
            .collect();
        assert_eq!(ids.len(), 2);
        env.manager.activate_profile(&ids[1]).await.unwrap();
        assert_eq!(env.manager.snapshot().inbounds.len(), 1);

        // Failed refresh keeps existing profiles and the open VPN.
        fetcher.set(url, Err("subscription request timed out".into()));
        env.manager.refresh_subscriptions().await.unwrap();
        let snapshot = env.manager.snapshot();
        assert_eq!(snapshot.vpn.profiles.len(), 2);
        assert_eq!(snapshot.vpn.subscriptions[0].status, SubscriptionStatus::Error);
        assert_eq!(
            snapshot.vpn.subscriptions[0].error.as_deref(),
            Some("subscription request timed out")
        );
        assert_eq!(snapshot.vpn.subscriptions[0].profile_count, 2);
        assert_eq!(snapshot.vpn.active_profile.as_deref(), Some(ids[1].as_str()));
        assert_eq!(snapshot.inbounds.len(), 1);

        // Refreshing with reordered/changed nodes keeps LINK_B's stable id active.
        fetcher.set(url, Ok(format!("{LINK_C}\n{LINK_B}\n").into_bytes()));
        env.manager.refresh_subscriptions().await.unwrap();
        let snapshot = env.manager.snapshot();
        assert_eq!(snapshot.vpn.profiles.len(), 2);
        assert_eq!(snapshot.vpn.subscriptions[0].status, SubscriptionStatus::Ready);
        assert_eq!(snapshot.vpn.profiles[0].name, "Node C");
        assert_eq!(snapshot.vpn.profiles[1].name, "Node B");
        assert_eq!(snapshot.vpn.active_profile.as_deref(), Some(ids[1].as_str()));
        assert_eq!(snapshot.inbounds.len(), 1);

        // Replacing everything removes the active profile and closes the VPN.
        fetcher.set(url, Ok(format!("{LINK_A}\n").into_bytes()));
        env.manager.refresh_subscriptions().await.unwrap();
        let snapshot = env.manager.snapshot();
        assert_eq!(snapshot.vpn.profiles.len(), 1);
        assert_eq!(snapshot.vpn.active_profile, None);
        assert!(snapshot.inbounds.is_empty());
        assert_eq!(snapshot.active_outbound, DIRECT_TAG);
    }

    #[tokio::test]
    async fn mode_and_additions_persist_and_disabled_inbound_is_reported() {
        let env = TestEnv::new("mode", ephemeral_config(), Arc::new(FakeFetcher::default()));
        env.manager.set_mode(VpnMode::Tun).await.unwrap();
        assert_eq!(env.manager.snapshot().vpn.mode, VpnMode::Tun);
        assert_eq!(env.config().mode, VpnMode::Tun);
        env.manager.set_mode(VpnMode::Xray).await.unwrap();
        assert_eq!(env.config().mode, VpnMode::Xray);

        env.manager.add_profile(LINK_A).await.unwrap();
        assert_eq!(
            env.manager.activate_profile("missing").await.unwrap_err(),
            "profile not found"
        );

        // Simulate --no-inbound: activation fails cleanly and stays closed.
        let dir = env.dir.join("no-inbound");
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.toml");
        let router = Arc::new(StaticRouter::new(DIRECT_TAG));
        let engine = Engine::new(Default::default(), router.clone());
        engine
            .outbounds
            .add(Arc::new(Direct::new(DIRECT_TAG, Arc::new(SystemResolver))))
            .unwrap();
        let mut config = ephemeral_config();
        config.profiles.push(ProfileEntry {
            id: String::new(),
            name: None,
            link: LINK_A.into(),
        });
        config.normalize().unwrap();
        let manager = VpnManager::new(
            engine.clone(),
            router,
            path,
            config,
            None,
            false,
            Arc::new(FakeFetcher::default()),
        )
        .unwrap();
        let id = manager.snapshot().vpn.profiles[0].id.clone();
        let error = manager.activate_profile(&id).await.unwrap_err();
        assert!(error.contains("--no-inbound"), "{error}");
        let snapshot = manager.snapshot();
        assert_eq!(snapshot.vpn.active_profile, None);
        assert!(snapshot.inbounds.is_empty());
    }

    #[tokio::test]
    async fn control_socket_exposes_vpn_operations() {
        let env = TestEnv::new("socket", ephemeral_config(), Arc::new(FakeFetcher::default()));
        let socket = env.dir.join("control.sock");
        let server = ControlServer::bind_with(
            env.engine.clone(),
            env.router.clone(),
            env.manager.clone(),
            &socket,
        )
        .await
        .unwrap();
        let mut client = ControlClient::connect(&socket).await.unwrap();
        let snapshot = client.snapshot().await.unwrap();
        assert!(snapshot.vpn.config_path.is_some());
        assert_eq!(snapshot.vpn.mode, VpnMode::Xray);
        assert!(snapshot.vpn.profiles.is_empty());

        let snapshot = client.add_profile(LINK_A).await.unwrap();
        let id = snapshot.vpn.profiles[0].id.clone();
        let snapshot = client.activate_profile(&id).await.unwrap();
        assert_eq!(snapshot.vpn.active_profile.as_deref(), Some(id.as_str()));
        assert_eq!(snapshot.inbounds.len(), 1);

        let snapshot = client.set_mode(VpnMode::Tun).await.unwrap();
        assert_eq!(snapshot.vpn.mode, VpnMode::Tun);
        let snapshot = client.close_vpn().await.unwrap();
        assert_eq!(snapshot.vpn.active_profile, None);
        assert!(snapshot.inbounds.is_empty());

        let error = client.activate_profile("nope").await.unwrap_err();
        assert!(error.to_string().contains("profile not found"), "{error}");
        // SetOutbound("direct") behaves as closing the VPN.
        let _ = client.set_outbound("direct").await.unwrap();
        server.shutdown().await;

        // Config saved mode/profile survive a restart.
        let saved = Config::load(&env.path, false).unwrap();
        assert_eq!(saved.mode, VpnMode::Tun);
        assert_eq!(saved.profiles.len(), 1);
    }
}
