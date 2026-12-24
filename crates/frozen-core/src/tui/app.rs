//! Pure FROZ TUI state and key handling, independent of terminal I/O.

use std::path::PathBuf;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use frozen_proxy::control::{
    ConnectionSnapshot, ControlSnapshot, InboundSnapshot, OutboundSnapshot, ProfileSnapshot,
    SubscriptionSnapshot, VpnMode, VpnSnapshot,
};
use frozen_proxy::profile;

use crate::VERSION;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum View {
    Vpn,
    Dashboard,
    Outbounds,
    Inbounds,
    Connections,
    Help,
}

impl View {
    pub const ALL: [View; 6] = [
        View::Vpn,
        View::Dashboard,
        View::Outbounds,
        View::Inbounds,
        View::Connections,
        View::Help,
    ];

    pub fn index(self) -> usize {
        match self {
            View::Vpn => 0,
            View::Dashboard => 1,
            View::Outbounds => 2,
            View::Inbounds => 3,
            View::Connections => 4,
            View::Help => 5,
        }
    }

    pub fn next(self) -> Self {
        Self::ALL[(self.index() + 1) % Self::ALL.len()]
    }

    pub fn previous(self) -> Self {
        Self::ALL[(self.index() + Self::ALL.len() - 1) % Self::ALL.len()]
    }
}

/// A control request produced by user input and executed asynchronously.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    Refresh,
    SetOutbound(String),
    CloseConnection(u64),
    ActivateProfile(String),
    CloseVpn,
    SetMode(VpnMode),
    AddSubscription(String),
    AddProfile(String),
}

impl Command {
    pub fn is_add(&self) -> bool {
        matches!(self, Command::AddSubscription(_) | Command::AddProfile(_))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoticeKind {
    Info,
    Success,
    Error,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Notice {
    pub kind: NoticeKind,
    pub text: String,
}

/// The single `+` dialog: accepts either a subscription URL or a share link.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AddDialog {
    pub input: String,
    pub pending: bool,
}

pub struct App {
    pub view: View,
    help_return: View,
    pub snapshot: Option<ControlSnapshot>,
    pub connected: bool,
    pub connection_error: Option<String>,
    pub notice: Option<Notice>,
    pub profile_index: usize,
    pub outbound_index: usize,
    pub inbound_index: usize,
    pub connection_index: usize,
    pub profile_offset: usize,
    pub outbound_offset: usize,
    pub inbound_offset: usize,
    pub connection_offset: usize,
    pub add_dialog: Option<AddDialog>,
    pub should_quit: bool,
    pub control_path: String,
    pub version: &'static str,
}

impl App {
    pub fn new(control_path: PathBuf) -> Self {
        Self {
            view: View::Vpn,
            help_return: View::Vpn,
            snapshot: None,
            connected: false,
            connection_error: None,
            notice: None,
            profile_index: 0,
            outbound_index: 0,
            inbound_index: 0,
            connection_index: 0,
            profile_offset: 0,
            outbound_offset: 0,
            inbound_offset: 0,
            connection_offset: 0,
            add_dialog: None,
            should_quit: false,
            control_path: control_path.display().to_string(),
            version: VERSION,
        }
    }

    pub fn vpn(&self) -> Option<&VpnSnapshot> {
        self.snapshot.as_ref().map(|snapshot| &snapshot.vpn)
    }

    pub fn profiles(&self) -> &[ProfileSnapshot] {
        self.vpn()
            .map(|vpn| vpn.profiles.as_slice())
            .unwrap_or(&[])
    }

    pub fn subscriptions(&self) -> &[SubscriptionSnapshot] {
        self.vpn()
            .map(|vpn| vpn.subscriptions.as_slice())
            .unwrap_or(&[])
    }

    pub fn vpn_mode(&self) -> VpnMode {
        self.vpn().map(|vpn| vpn.mode).unwrap_or_default()
    }

    pub fn active_profile_id(&self) -> Option<&str> {
        self.vpn().and_then(|vpn| vpn.active_profile.as_deref())
    }

    pub fn outbounds(&self) -> &[OutboundSnapshot] {
        self.snapshot
            .as_ref()
            .map(|snapshot| snapshot.outbounds.as_slice())
            .unwrap_or(&[])
    }

    pub fn inbounds(&self) -> &[InboundSnapshot] {
        self.snapshot
            .as_ref()
            .map(|snapshot| snapshot.inbounds.as_slice())
            .unwrap_or(&[])
    }

    pub fn connections(&self) -> &[ConnectionSnapshot] {
        self.snapshot
            .as_ref()
            .map(|snapshot| snapshot.connections.list.as_slice())
            .unwrap_or(&[])
    }

    pub fn selected_profile(&self) -> Option<&ProfileSnapshot> {
        self.profiles().get(self.profile_index)
    }

    pub fn selected_outbound(&self) -> Option<&OutboundSnapshot> {
        self.outbounds().get(self.outbound_index)
    }

    pub fn selected_inbound(&self) -> Option<&InboundSnapshot> {
        self.inbounds().get(self.inbound_index)
    }

    pub fn selected_connection(&self) -> Option<&ConnectionSnapshot> {
        self.connections().get(self.connection_index)
    }

    pub fn set_notice(&mut self, kind: NoticeKind, text: impl Into<String>) {
        self.notice = Some(Notice {
            kind,
            text: text.into(),
        });
    }

    pub fn apply_snapshot(&mut self, snapshot: ControlSnapshot) {
        let previous_profile = self
            .selected_profile()
            .map(|profile| profile.id.clone());
        let previous_outbound = self.selected_outbound().map(|item| item.tag.clone());
        let previous_inbound = self.selected_inbound().map(|item| item.id);
        let previous_connection = self.selected_connection().map(|item| item.id);

        if let Some(previous) = previous_profile {
            if let Some(index) = snapshot
                .vpn
                .profiles
                .iter()
                .position(|profile| profile.id == previous)
            {
                self.profile_index = index;
            }
        }
        self.selected_outbound_index_from(&snapshot, previous_outbound.as_deref());
        self.selected_inbound_index_from(&snapshot, previous_inbound);
        self.selected_connection_index_from(&snapshot, previous_connection);

        self.profile_index = clamp_index(self.profile_index, snapshot.vpn.profiles.len());
        self.outbound_index = clamp_index(self.outbound_index, snapshot.outbounds.len());
        self.inbound_index = clamp_index(self.inbound_index, snapshot.inbounds.len());
        self.connection_index = clamp_index(self.connection_index, snapshot.connections.list.len());
        self.profile_offset = clamp_offset(self.profile_offset, snapshot.vpn.profiles.len());
        self.outbound_offset = clamp_offset(self.outbound_offset, snapshot.outbounds.len());
        self.inbound_offset = clamp_offset(self.inbound_offset, snapshot.inbounds.len());
        self.connection_offset =
            clamp_offset(self.connection_offset, snapshot.connections.list.len());

        self.snapshot = Some(snapshot);
        self.connected = true;
        self.connection_error = None;
    }

    fn selected_outbound_index_from(&mut self, snapshot: &ControlSnapshot, previous: Option<&str>) {
        if let Some(previous) = previous {
            if let Some(index) = snapshot
                .outbounds
                .iter()
                .position(|item| item.tag == previous)
            {
                self.outbound_index = index;
            }
        }
    }

    fn selected_inbound_index_from(&mut self, snapshot: &ControlSnapshot, previous: Option<u64>) {
        if let Some(previous) = previous {
            if let Some(index) = snapshot
                .inbounds
                .iter()
                .position(|item| item.id == previous)
            {
                self.inbound_index = index;
            }
        }
    }

    fn selected_connection_index_from(
        &mut self,
        snapshot: &ControlSnapshot,
        previous: Option<u64>,
    ) {
        if let Some(previous) = previous {
            if let Some(index) = snapshot
                .connections
                .list
                .iter()
                .position(|item| item.id == previous)
            {
                self.connection_index = index;
            }
        }
    }

    pub fn apply_connection_error(&mut self, error: impl Into<String>) {
        self.connected = false;
        self.connection_error = Some(error.into());
    }

    pub fn apply_action_failure(&mut self, message: impl Into<String>) {
        self.set_notice(NoticeKind::Error, message);
    }

    pub fn abort_add_pending(&mut self) {
        if let Some(dialog) = self.add_dialog.as_mut() {
            dialog.pending = false;
        }
    }

    /// Called when an add request completes; failures keep the dialog text.
    pub fn finish_add(&mut self, success: bool) {
        if success {
            self.add_dialog = None;
        } else {
            self.abort_add_pending();
        }
    }

    fn switch_view(&mut self, view: View) {
        if view == self.view {
            return;
        }
        if view == View::Help {
            self.help_return = self.view;
        }
        self.view = view;
    }

    fn toggle_help(&mut self) {
        if self.view == View::Help {
            self.view = self.help_return;
        } else {
            self.help_return = self.view;
            self.view = View::Help;
        }
    }

    fn leave_help(&mut self) {
        if self.view == View::Help {
            self.view = self.help_return;
        }
    }

    fn list_len(&self) -> Option<usize> {
        match self.view {
            View::Vpn => Some(self.profiles().len()),
            View::Outbounds => Some(self.outbounds().len()),
            View::Inbounds => Some(self.inbounds().len()),
            View::Connections => Some(self.connections().len()),
            View::Dashboard | View::Help => None,
        }
    }

    fn move_selection(&mut self, delta: isize) {
        let Some(len) = self.list_len() else {
            return;
        };
        if len == 0 {
            return;
        }
        match self.view {
            View::Vpn => self.profile_index = step_index(self.profile_index, len, delta),
            View::Outbounds => self.outbound_index = step_index(self.outbound_index, len, delta),
            View::Inbounds => self.inbound_index = step_index(self.inbound_index, len, delta),
            View::Connections => {
                self.connection_index = step_index(self.connection_index, len, delta)
            }
            View::Dashboard | View::Help => {}
        }
    }

    fn select_edge(&mut self, end: bool) {
        let Some(len) = self.list_len() else {
            return;
        };
        if len == 0 {
            return;
        }
        let index = if end { len - 1 } else { 0 };
        match self.view {
            View::Vpn => self.profile_index = index,
            View::Outbounds => self.outbound_index = index,
            View::Inbounds => self.inbound_index = index,
            View::Connections => self.connection_index = index,
            View::Dashboard | View::Help => {}
        }
    }

    fn activate_outbound(&mut self) -> Option<Command> {
        if !self.connected {
            self.set_notice(NoticeKind::Error, "engine is not connected");
            return None;
        }
        let Some(tag) = self
            .selected_outbound()
            .map(|outbound| outbound.tag.clone())
        else {
            self.set_notice(NoticeKind::Info, "no outbound selected");
            return None;
        };
        if self
            .snapshot
            .as_ref()
            .is_some_and(|snapshot| snapshot.active_outbound == tag)
        {
            self.set_notice(
                NoticeKind::Info,
                format!("outbound '{tag}' is already active"),
            );
            return None;
        }
        Some(Command::SetOutbound(tag))
    }

    fn close_selected_connection(&mut self) -> Option<Command> {
        if !self.connected {
            self.set_notice(NoticeKind::Error, "engine is not connected");
            return None;
        }
        let Some(id) = self.selected_connection().map(|connection| connection.id) else {
            self.set_notice(NoticeKind::Info, "no connection selected");
            return None;
        };
        Some(Command::CloseConnection(id))
    }

    fn open_add_dialog(&mut self) {
        if self.add_dialog.is_none() {
            self.add_dialog = Some(AddDialog::default());
        }
    }

    fn toggle_selected_profile(&mut self) -> Option<Command> {
        if !self.connected {
            self.set_notice(NoticeKind::Error, "engine is not connected");
            return None;
        }
        let Some(profile) = self.selected_profile().cloned() else {
            self.set_notice(
                NoticeKind::Info,
                "no VPN profile selected — press + to add a subscription or share link",
            );
            return None;
        };
        if self.active_profile_id() == Some(profile.id.as_str()) {
            Some(Command::CloseVpn)
        } else {
            Some(Command::ActivateProfile(profile.id))
        }
    }

    fn close_vpn_key(&mut self) -> Option<Command> {
        if !self.connected {
            self.set_notice(NoticeKind::Error, "engine is not connected");
            return None;
        }
        if self.active_profile_id().is_none() {
            self.set_notice(NoticeKind::Info, "VPN is already closed");
            return None;
        }
        Some(Command::CloseVpn)
    }

    fn toggle_mode(&mut self) -> Option<Command> {
        if !self.connected {
            self.set_notice(NoticeKind::Error, "engine is not connected");
            return None;
        }
        Some(Command::SetMode(self.vpn_mode().toggled()))
    }

    fn submit_add(&mut self) -> Option<Command> {
        if !self.connected {
            self.set_notice(NoticeKind::Error, "engine is not connected");
            return None;
        }
        let dialog = self.add_dialog.as_mut()?;
        if dialog.pending {
            return None;
        }
        let input = dialog.input.trim().to_owned();
        if input.is_empty() {
            self.set_notice(NoticeKind::Info, "enter a subscription URL or share link");
            return None;
        }
        if input.len() > profile::MAX_LINK_LEN {
            self.set_notice(NoticeKind::Error, "input is too long");
            return None;
        }
        dialog.pending = true;
        let lower = input.to_ascii_lowercase();
        if lower.starts_with("http://") || lower.starts_with("https://") {
            Some(Command::AddSubscription(input))
        } else {
            Some(Command::AddProfile(input))
        }
    }

    fn insert_dialog_text(&mut self, text: &str) -> bool {
        let Some(dialog) = self.add_dialog.as_mut() else {
            return false;
        };
        if dialog.pending {
            return false;
        }
        if dialog.input.len() + text.len() > profile::MAX_LINK_LEN {
            return false;
        }
        dialog.input.push_str(text);
        true
    }

    /// Handles terminal bracketed-paste events. Returns whether the UI changed.
    pub fn on_paste(&mut self, text: &str) -> bool {
        let Some(dialog) = self.add_dialog.as_ref() else {
            return false;
        };
        if dialog.pending {
            return false;
        }
        let line = text
            .lines()
            .map(str::trim)
            .find(|line| !line.is_empty())
            .unwrap_or("");
        if line.is_empty() || line.chars().any(char::is_control) {
            return false;
        }
        if !self.insert_dialog_text(line) {
            self.set_notice(NoticeKind::Info, "input limit reached (16 KiB)");
            return false;
        }
        true
    }

    fn handle_dialog_key(&mut self, key: KeyEvent) -> Option<Command> {
        let Some(dialog) = self.add_dialog.as_mut() else {
            return None;
        };
        if dialog.pending {
            return None;
        }
        match key.code {
            KeyCode::Esc => {
                self.add_dialog = None;
                None
            }
            KeyCode::Enter => self.submit_add(),
            KeyCode::Backspace => {
                if let Some(dialog) = self.add_dialog.as_mut() {
                    dialog.input.pop();
                }
                None
            }
            KeyCode::Char('u') | KeyCode::Char('U')
                if key.modifiers.contains(KeyModifiers::CONTROL) =>
            {
                if let Some(dialog) = self.add_dialog.as_mut() {
                    dialog.input.clear();
                }
                None
            }
            KeyCode::Char(ch)
                if !key
                    .modifiers
                    .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT) =>
            {
                if !ch.is_control() && self.insert_dialog_text(&ch.to_string()) {
                    // Inserted; otherwise the input limit is silently enforced.
                }
                None
            }
            _ => None,
        }
    }

    pub fn on_key(&mut self, key: KeyEvent) -> Option<Command> {
        if key.modifiers.contains(KeyModifiers::CONTROL) {
            if matches!(key.code, KeyCode::Char('c') | KeyCode::Char('C')) {
                self.should_quit = true;
                return None;
            }
        }
        if self.add_dialog.is_some() {
            return self.handle_dialog_key(key);
        }

        match key.code {
            KeyCode::Char('q') => {
                self.should_quit = true;
                None
            }
            KeyCode::Char('+') => {
                self.open_add_dialog();
                None
            }
            KeyCode::Char('?') => {
                self.toggle_help();
                None
            }
            KeyCode::Esc => {
                self.leave_help();
                None
            }
            KeyCode::Char(c @ '1'..='6') => {
                let index = (c as u8 - b'1') as usize;
                self.switch_view(View::ALL[index]);
                None
            }
            KeyCode::Tab | KeyCode::Right => {
                let next = self.view.next();
                self.switch_view(next);
                None
            }
            KeyCode::BackTab | KeyCode::Left => {
                let previous = self.view.previous();
                self.switch_view(previous);
                None
            }
            KeyCode::Char('r') => Some(Command::Refresh),
            KeyCode::Down | KeyCode::Char('j') => {
                self.move_selection(1);
                None
            }
            KeyCode::Up | KeyCode::Char('k') => {
                self.move_selection(-1);
                None
            }
            KeyCode::PageDown => {
                self.move_selection(10);
                None
            }
            KeyCode::PageUp => {
                self.move_selection(-10);
                None
            }
            KeyCode::Home | KeyCode::Char('g') => {
                self.select_edge(false);
                None
            }
            KeyCode::End | KeyCode::Char('G') => {
                self.select_edge(true);
                None
            }
            KeyCode::Enter if self.view == View::Vpn => self.toggle_selected_profile(),
            KeyCode::Enter if self.view == View::Outbounds => self.activate_outbound(),
            KeyCode::Char('m') if self.view == View::Vpn => self.toggle_mode(),
            KeyCode::Char('c') if self.view == View::Vpn => self.close_vpn_key(),
            KeyCode::Char('x') | KeyCode::Delete if self.view == View::Connections => {
                self.close_selected_connection()
            }
            _ => None,
        }
    }
}

fn clamp_index(index: usize, len: usize) -> usize {
    if len == 0 {
        0
    } else {
        index.min(len - 1)
    }
}

fn clamp_offset(offset: usize, len: usize) -> usize {
    if len == 0 {
        0
    } else {
        offset.min(len - 1)
    }
}

fn step_index(current: usize, len: usize, delta: isize) -> usize {
    let last = len.saturating_sub(1) as isize;
    let current = current.min(len.saturating_sub(1)) as isize;
    (current + delta).clamp(0, last) as usize
}

#[cfg(test)]
mod tests {
    use super::*;
    use frozen_proxy::control::{
        ConnectionsSnapshot, SubscriptionStatus, VpnSnapshot,
    };

    const LINK_A: &str = "vless://11111111-2222-3333-4444-555555555555@example.org:443?security=tls#Node%20A";

    fn snapshot() -> ControlSnapshot {
        ControlSnapshot {
            version: "0.1.0".into(),
            pid: 42,
            active_outbound: "direct".into(),
            inbounds: vec![InboundSnapshot {
                id: 1,
                tag: "mixed-in".into(),
                protocol: "mixed".into(),
                listen: "127.0.0.1:1080".into(),
                udp: true,
            }],
            outbounds: vec![
                OutboundSnapshot {
                    tag: "direct".into(),
                    protocol: "direct".into(),
                    attempts: 3,
                    failures: 0,
                    health: "healthy".into(),
                },
                OutboundSnapshot {
                    tag: "vpn-manual-1".into(),
                    protocol: "vless".into(),
                    attempts: 2,
                    failures: 1,
                    health: "healthy".into(),
                },
                OutboundSnapshot {
                    tag: "block".into(),
                    protocol: "block".into(),
                    attempts: 0,
                    failures: 0,
                    health: "unknown".into(),
                },
            ],
            connections: ConnectionsSnapshot {
                active: 2,
                limit: 4096,
                accepted: 10,
                rejected: 1,
                uploaded: 2048,
                downloaded: 4096,
                list: vec![
                    ConnectionSnapshot {
                        id: 7,
                        inbound_tag: "mixed-in".into(),
                        source: "127.0.0.1:50000".into(),
                        network: Some("tcp".into()),
                        destination: Some("example.com:443".into()),
                        outbound_tag: Some("direct".into()),
                        uploaded: 100,
                        downloaded: 200,
                    },
                    ConnectionSnapshot {
                        id: 9,
                        inbound_tag: "mixed-in".into(),
                        source: "127.0.0.1:50001".into(),
                        network: Some("udp".into()),
                        destination: Some("1.1.1.1:53".into()),
                        outbound_tag: Some("direct".into()),
                        uploaded: 10,
                        downloaded: 20,
                    },
                ],
            },
            vpn: VpnSnapshot {
                config_path: Some("/home/u/.config/frozen-core/config.toml".into()),
                mode: VpnMode::Xray,
                active_profile: None,
                profiles: vec![
                    ProfileSnapshot {
                        id: "manual-1".into(),
                        name: "Node A".into(),
                        protocol: "vless".into(),
                        source: "manual".into(),
                        subscription_id: None,
                    },
                    ProfileSnapshot {
                        id: "sub-1/abcdef0123456789".into(),
                        name: "Node B".into(),
                        protocol: "trojan".into(),
                        source: "Provider".into(),
                        subscription_id: Some("sub-1".into()),
                    },
                ],
                subscriptions: vec![SubscriptionSnapshot {
                    id: "sub-1".into(),
                    name: "Provider".into(),
                    display_url: "https://sub.example.com/…".into(),
                    status: SubscriptionStatus::Ready,
                    profile_count: 1,
                    error: None,
                }],
            },
        }
    }

    fn key(code: KeyCode) -> KeyEvent {
        KeyEvent::new(code, KeyModifiers::NONE)
    }

    fn connected_app() -> App {
        let mut app = App::new(PathBuf::from("/tmp/control.sock"));
        app.apply_snapshot(snapshot());
        app
    }

    #[test]
    fn snapshot_marks_connected_and_restores_selection_by_identity() {
        let mut app = connected_app();
        assert!(app.connected);
        assert_eq!(app.view, View::Vpn);
        assert_eq!(app.profiles().len(), 2);
        assert_eq!(app.outbounds().len(), 3);
        assert_eq!(app.connections().len(), 2);
        assert_eq!(app.vpn_mode(), VpnMode::Xray);

        // Profile selection survives refresh and clamps when removed.
        app.on_key(key(KeyCode::Down));
        assert_eq!(app.selected_profile().unwrap().id, "sub-1/abcdef0123456789");
        let mut changed = snapshot();
        changed.vpn.profiles.retain(|p| p.id == "sub-1/abcdef0123456789");
        app.apply_snapshot(changed);
        assert_eq!(app.profile_index, 0);
        assert_eq!(app.selected_profile().unwrap().name, "Node B");

        app.view = View::Outbounds;
        app.on_key(key(KeyCode::Down));
        assert_eq!(app.outbound_index, 1);
        assert_eq!(app.selected_outbound().unwrap().tag, "vpn-manual-1");
        app.on_key(key(KeyCode::Down));
        assert_eq!(app.outbound_index, 2);
        assert_eq!(app.selected_outbound().unwrap().tag, "block");

        // Remove the selected outbound: index clamps to the new last item.
        let mut changed = snapshot();
        changed.outbounds.retain(|outbound| outbound.tag != "block");
        app.apply_snapshot(changed);
        assert_eq!(app.outbound_index, 1);
        assert_eq!(app.selected_outbound().unwrap().tag, "vpn-manual-1");
    }

    #[test]
    fn keys_switch_views_and_help_returns_to_previous_view() {
        let mut app = connected_app();
        app.on_key(key(KeyCode::Char('2')));
        assert_eq!(app.view, View::Dashboard);
        app.on_key(key(KeyCode::Char('4')));
        assert_eq!(app.view, View::Inbounds);
        app.on_key(key(KeyCode::Tab));
        assert_eq!(app.view, View::Connections);
        app.on_key(key(KeyCode::BackTab));
        assert_eq!(app.view, View::Inbounds);
        app.on_key(key(KeyCode::Char('?')));
        assert_eq!(app.view, View::Help);
        app.on_key(key(KeyCode::Char('?')));
        assert_eq!(app.view, View::Inbounds);

        app.on_key(key(KeyCode::Char('3')));
        app.on_key(key(KeyCode::Char('?')));
        assert_eq!(app.view, View::Help);
        app.on_key(key(KeyCode::Esc));
        assert_eq!(app.view, View::Outbounds);

        app.on_key(key(KeyCode::Char('1')));
        assert_eq!(app.view, View::Vpn);
    }

    #[test]
    fn selection_navigation_is_clamped_and_empty_lists_are_safe() {
        let mut app = connected_app();
        app.on_key(key(KeyCode::Up));
        assert_eq!(app.profile_index, 0);
        app.on_key(key(KeyCode::End));
        assert_eq!(app.profile_index, 1);
        app.on_key(key(KeyCode::Down));
        assert_eq!(app.profile_index, 1);
        app.on_key(key(KeyCode::Home));
        assert_eq!(app.profile_index, 0);

        let mut empty = App::new(PathBuf::from("/tmp/control.sock"));
        let mut empty_snapshot = snapshot();
        empty_snapshot.vpn.profiles.clear();
        empty_snapshot.outbounds.clear();
        empty.apply_snapshot(empty_snapshot);
        empty.on_key(key(KeyCode::Down));
        assert_eq!(
            empty.on_key(key(KeyCode::Enter)),
            None,
            "no profile selected"
        );
        assert!(empty.notice.as_ref().unwrap().text.contains("press +"));
        empty.view = View::Outbounds;
        empty.on_key(key(KeyCode::Down));
        empty.on_key(key(KeyCode::Enter));
        assert!(empty.selected_outbound().is_none());
        assert!(empty.notice.as_ref().unwrap().text.contains("no outbound"));
    }

    #[test]
    fn vpn_open_close_and_mode_toggle_emit_commands() {
        let mut app = connected_app();
        app.view = View::Vpn;

        // Enter opens the selected (inactive) profile.
        assert_eq!(
            app.on_key(key(KeyCode::Enter)),
            Some(Command::ActivateProfile("manual-1".into()))
        );

        // When the selected profile is active, Enter closes the VPN.
        let mut open = snapshot();
        open.vpn.active_profile = Some("manual-1".into());
        open.active_outbound = "vpn-manual-1".into();
        app.apply_snapshot(open);
        assert_eq!(app.on_key(key(KeyCode::Enter)), Some(Command::CloseVpn));
        assert_eq!(app.on_key(key(KeyCode::Char('c'))), Some(Command::CloseVpn));

        // Select another profile: Enter switches to it instead of closing.
        app.on_key(key(KeyCode::Down));
        assert_eq!(
            app.on_key(key(KeyCode::Enter)),
            Some(Command::ActivateProfile("sub-1/abcdef0123456789".into()))
        );

        // Mode toggle emits the opposite mode.
        assert_eq!(
            app.on_key(key(KeyCode::Char('m'))),
            Some(Command::SetMode(VpnMode::Tun))
        );

        // When closed, `c` only informs.
        let mut closed = snapshot();
        closed.vpn.mode = VpnMode::Tun;
        app.apply_snapshot(closed);
        assert_eq!(app.on_key(key(KeyCode::Char('m'))), Some(Command::SetMode(VpnMode::Xray)));
        assert_eq!(app.on_key(key(KeyCode::Char('c'))), None);
        assert!(app.notice.as_ref().unwrap().text.contains("already closed"));

        app.apply_connection_error("socket closed");
        assert_eq!(app.on_key(key(KeyCode::Enter)), None);
        assert_eq!(app.on_key(key(KeyCode::Char('m'))), None);
        assert_eq!(app.on_key(key(KeyCode::Char('c'))), None);
        assert!(app.notice.as_ref().unwrap().text.contains("not connected"));
    }

    #[test]
    fn plus_dialog_accepts_subscription_urls_and_share_links() {
        let mut app = connected_app();

        // '+' works from any view and does not leak normal shortcuts to the dashboard.
        app.view = View::Dashboard;
        app.on_key(key(KeyCode::Char('+')));
        assert_eq!(app.add_dialog, Some(AddDialog::default()));

        // Typing 'q' inside the dialog edits text rather than quitting.
        app.on_key(key(KeyCode::Char('h')));
        app.on_key(key(KeyCode::Char('t')));
        app.on_key(key(KeyCode::Char('t')));
        app.on_key(key(KeyCode::Char('p')));
        app.on_key(key(KeyCode::Char('s')));
        app.on_key(key(KeyCode::Char(':')));
        app.on_key(key(KeyCode::Char('/')));
        app.on_key(key(KeyCode::Char('/')));
        app.on_paste("example.com/sub?token=SECRET");
        assert!(!app.should_quit);
        assert_eq!(
            app.add_dialog.as_ref().unwrap().input,
            "https://example.com/sub?token=SECRET"
        );
        assert_eq!(
            app.on_key(key(KeyCode::Enter)),
            Some(Command::AddSubscription(
                "https://example.com/sub?token=SECRET".into()
            ))
        );
        assert!(app.add_dialog.as_ref().unwrap().pending);
        // Pending requests ignore further typing/Enter until the result arrives.
        app.on_key(key(KeyCode::Char('x')));
        assert_eq!(app.on_key(key(KeyCode::Enter)), None);
        assert_eq!(
            app.add_dialog.as_ref().unwrap().input,
            "https://example.com/sub?token=SECRET"
        );

        // Failure keeps the dialog and the text, ready for correction and retry.
        app.finish_add(false);
        assert!(!app.add_dialog.as_ref().unwrap().pending);
        app.on_key(key(KeyCode::Char('x')));
        assert!(app.add_dialog.as_ref().unwrap().input.ends_with("SECRETx"));
        app.on_key(key(KeyCode::Backspace));
        app.on_key(KeyEvent::new(KeyCode::Char('u'), KeyModifiers::CONTROL));
        assert_eq!(app.add_dialog.as_ref().unwrap().input, "");

        // Share links are classified as profiles.
        app.on_paste(LINK_A);
        assert_eq!(
            app.on_key(key(KeyCode::Enter)),
            Some(Command::AddProfile(LINK_A.into()))
        );
        // Success closes the dialog; a new '+' starts empty.
        app.finish_add(true);
        assert!(app.add_dialog.is_none());
        app.on_key(key(KeyCode::Char('+')));
        assert_eq!(app.add_dialog, Some(AddDialog::default()));

        // Esc cancels when not pending; empty input does not emit a command.
        assert_eq!(app.on_key(key(KeyCode::Enter)), None);
        assert!(app.notice.as_ref().unwrap().text.contains("enter a subscription"));
        app.on_key(key(KeyCode::Esc));
        assert!(app.add_dialog.is_none());
    }

    #[test]
    fn plus_dialog_respects_connection_state_and_input_limit() {
        let mut disconnected = App::new(PathBuf::from("/tmp/control.sock"));
        disconnected.on_key(key(KeyCode::Char('+')));
        disconnected.on_paste(LINK_A);
        assert_eq!(disconnected.on_key(key(KeyCode::Enter)), None);
        assert!(disconnected.notice.as_ref().unwrap().text.contains("not connected"));
        assert!(disconnected.add_dialog.is_some());

        let mut app = connected_app();
        app.on_key(key(KeyCode::Char('+')));
        let huge = format!("https://example.com/{}", "a".repeat(profile::MAX_LINK_LEN));
        assert!(!app.on_paste(&huge), "oversized paste must be rejected");
        assert_eq!(app.add_dialog.as_ref().unwrap().input, "");
        assert!(app.notice.as_ref().unwrap().text.contains("limit"));
        // Typing stops at the limit as well.
        let exact = "x".repeat(profile::MAX_LINK_LEN);
        assert!(app.on_paste(&exact));
        assert!(!app.on_paste("y"));
        assert_eq!(app.add_dialog.as_ref().unwrap().input.len(), profile::MAX_LINK_LEN);
    }

    #[test]
    fn outbound_activation_and_connection_close_emit_commands() {
        let mut app = connected_app();
        app.view = View::Outbounds;

        // First row is already active.
        assert_eq!(app.on_key(key(KeyCode::Enter)), None);
        assert!(app.notice.as_ref().unwrap().text.contains("already active"));

        app.on_key(key(KeyCode::Down));
        assert_eq!(
            app.on_key(key(KeyCode::Enter)),
            Some(Command::SetOutbound("vpn-manual-1".into()))
        );

        app.view = View::Connections;
        assert_eq!(
            app.on_key(key(KeyCode::Char('x'))),
            Some(Command::CloseConnection(7))
        );
        app.on_key(key(KeyCode::Down));
        assert_eq!(
            app.on_key(key(KeyCode::Delete)),
            Some(Command::CloseConnection(9))
        );

        app.apply_connection_error("gone");
        assert_eq!(app.on_key(key(KeyCode::Char('x'))), None);
        assert!(!app.connected);
        // Last snapshot remains visible while disconnected.
        assert_eq!(app.connections().len(), 2);
    }

    #[test]
    fn quit_and_refresh_keys() {
        let mut app = connected_app();
        assert_eq!(app.on_key(key(KeyCode::Char('r'))), Some(Command::Refresh));
        app.on_key(KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL));
        assert!(app.should_quit);

        let mut app = connected_app();
        app.on_key(key(KeyCode::Char('q')));
        assert!(app.should_quit);
    }
}
