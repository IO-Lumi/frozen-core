//! FROZ terminal UI event loop and control-socket adapter.
//!
//! The UI only speaks to the engine through `frozen_proxy::control`; it never
//! shares engine internals or performs proxy networking itself.

pub mod app;
mod render;
mod terminal;

use std::path::PathBuf;
use std::time::Duration;

use crossterm::event::{self, Event, KeyEventKind};
use frozen_proxy::control::{ControlClient, ControlSnapshot, VpnMode};
use frozen_proxy::Error as ProxyError;
use tokio::sync::mpsc;
use tokio::time::MissedTickBehavior;

use crate::tui::app::{App, Command, NoticeKind};
use crate::tui::terminal::TuiTerminal;

const INPUT_INTERVAL: Duration = Duration::from_millis(50);
const REFRESH_INTERVAL: Duration = Duration::from_millis(750);
const COMMAND_QUEUE: usize = 16;
const RESULT_QUEUE: usize = 32;

#[derive(Debug, Clone)]
pub struct TuiConfig {
    pub control_path: PathBuf,
}

enum ControlFailure {
    Rejected(String),
    Connection(String),
}

impl ControlFailure {
    fn message(self) -> String {
        match self {
            ControlFailure::Rejected(message) | ControlFailure::Connection(message) => message,
        }
    }
}

struct WorkerResult {
    origin: Command,
    result: Result<ControlSnapshot, ControlFailure>,
}

pub async fn run(config: TuiConfig) -> std::io::Result<()> {
    let mut terminal = TuiTerminal::enter()?;
    let result = run_loop(&mut terminal, config).await;
    terminal.restore();
    result
}

async fn run_loop(terminal: &mut TuiTerminal, config: TuiConfig) -> std::io::Result<()> {
    let mut app = App::new(config.control_path.clone());
    let (command_tx, command_rx) = mpsc::channel::<Command>(COMMAND_QUEUE);
    let (result_tx, mut result_rx) = mpsc::channel::<WorkerResult>(RESULT_QUEUE);
    let worker = tokio::spawn(control_worker(config.control_path, command_rx, result_tx));

    let mut input_tick = tokio::time::interval(INPUT_INTERVAL);
    input_tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut refresh_tick = tokio::time::interval(REFRESH_INTERVAL);
    refresh_tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut pending_refreshes: usize = 0;
    let mut worker_alive = true;
    let mut dirty = true;

    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let mut sigint = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?;
    let mut sighup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())?;

    loop {
        if dirty {
            terminal
                .terminal_mut()
                .draw(|frame| render::render(frame, &mut app))?;
            dirty = false;
        }

        tokio::select! {
            _ = input_tick.tick() => {
                while event::poll(Duration::ZERO)? {
                    match event::read()? {
                        Event::Key(key)
                            if matches!(key.kind, KeyEventKind::Press | KeyEventKind::Repeat) =>
                        {
                            if let Some(command) = app.on_key(key) {
                                enqueue(
                                    &mut app,
                                    &command_tx,
                                    &mut pending_refreshes,
                                    command,
                                );
                            }
                            dirty = true;
                            if app.should_quit {
                                break;
                            }
                        }
                        Event::Paste(text) => {
                            if app.on_paste(&text) {
                                dirty = true;
                            }
                        }
                        Event::Resize(_, _) => dirty = true,
                        _ => {}
                    }
                }
                if app.should_quit {
                    break;
                }
            }
            _ = refresh_tick.tick() => {
                if pending_refreshes == 0 {
                    match command_tx.try_send(Command::Refresh) {
                        Ok(()) => pending_refreshes += 1,
                        Err(mpsc::error::TrySendError::Full(_)) => {}
                        Err(mpsc::error::TrySendError::Closed(_)) => {
                            worker_alive = false;
                            app.apply_connection_error("control worker stopped");
                            dirty = true;
                        }
                    }
                }
            }
            result = result_rx.recv(), if worker_alive => {
                match result {
                    Some(result) => {
                        if matches!(result.origin, Command::Refresh) {
                            pending_refreshes = pending_refreshes.saturating_sub(1);
                        }
                        apply_result(&mut app, result);
                        dirty = true;
                    }
                    None => {
                        worker_alive = false;
                        app.apply_connection_error("control worker stopped");
                        dirty = true;
                    }
                }
            }
            _ = sigterm.recv() => break,
            _ = sigint.recv() => break,
            _ = sighup.recv() => break,
        }
    }

    worker.abort();
    let _ = worker.await;
    Ok(())
}

fn enqueue(
    app: &mut App,
    command_tx: &mpsc::Sender<Command>,
    pending_refreshes: &mut usize,
    command: Command,
) {
    let is_refresh = matches!(command, Command::Refresh);
    let is_add = command.is_add();
    match command_tx.try_send(command) {
        Ok(()) => {
            if is_refresh {
                *pending_refreshes = pending_refreshes.saturating_add(1);
            }
        }
        Err(mpsc::error::TrySendError::Full(_)) => {
            if is_add {
                app.abort_add_pending();
            }
            app.apply_action_failure("control request queue is full; try again");
        }
        Err(mpsc::error::TrySendError::Closed(_)) => {
            if is_add {
                app.abort_add_pending();
            }
            app.apply_connection_error("control worker stopped");
        }
    }
}

async fn control_worker(
    path: PathBuf,
    mut commands: mpsc::Receiver<Command>,
    results: mpsc::Sender<WorkerResult>,
) {
    let mut client = ControlClient::new(path);
    while let Some(origin) = commands.recv().await {
        let raw = match &origin {
            Command::Refresh => client.snapshot().await,
            Command::SetOutbound(tag) => client.set_outbound(tag).await,
            Command::CloseConnection(id) => client.close_connection(*id).await,
            Command::ActivateProfile(id) => client.activate_profile(id).await,
            Command::CloseVpn => client.close_vpn().await,
            Command::SetMode(mode) => client.set_mode(*mode).await,
            Command::AddSubscription(url) => client.add_subscription(url).await,
            Command::AddProfile(link) => client.add_profile(link).await,
        };
        let result = match raw {
            Ok(snapshot) => Ok(snapshot),
            Err(ProxyError::Control(message)) => Err(ControlFailure::Rejected(message)),
            Err(error) => Err(ControlFailure::Connection(error.to_string())),
        };
        if results.send(WorkerResult { origin, result }).await.is_err() {
            break;
        }
    }
}

fn apply_result(app: &mut App, result: WorkerResult) {
    let WorkerResult { origin, result } = result;
    match (origin, result) {
        (Command::Refresh, Ok(snapshot)) => app.apply_snapshot(snapshot),
        (Command::Refresh, Err(failure)) => {
            app.apply_connection_error(failure.message());
        }
        (Command::SetOutbound(tag), Ok(snapshot)) => {
            app.apply_snapshot(snapshot);
            app.set_notice(NoticeKind::Success, format!("active outbound: {tag}"));
        }
        (Command::SetOutbound(_), Err(failure)) => {
            apply_failure(app, "switch outbound", failure);
        }
        (Command::CloseConnection(id), Ok(snapshot)) => {
            app.apply_snapshot(snapshot);
            app.set_notice(NoticeKind::Success, format!("closed connection #{id}"));
        }
        (Command::CloseConnection(_), Err(failure)) => {
            apply_failure(app, "close connection", failure);
        }
        (Command::ActivateProfile(id), Ok(snapshot)) => {
            app.apply_snapshot(snapshot);
            let name = app
                .profiles()
                .iter()
                .find(|profile| profile.id == id)
                .map(|profile| profile.name.clone())
                .unwrap_or(id);
            app.set_notice(NoticeKind::Success, format!("VPN opened: {name}"));
        }
        (Command::ActivateProfile(_), Err(failure)) => {
            apply_failure(app, "open VPN", failure);
        }
        (Command::CloseVpn, Ok(snapshot)) => {
            app.apply_snapshot(snapshot);
            app.set_notice(NoticeKind::Success, "VPN closed");
        }
        (Command::CloseVpn, Err(failure)) => {
            apply_failure(app, "close VPN", failure);
        }
        (Command::SetMode(mode), Ok(snapshot)) => {
            app.apply_snapshot(snapshot);
            app.set_notice(NoticeKind::Success, mode_notice(mode));
        }
        (Command::SetMode(_), Err(failure)) => {
            apply_failure(app, "switch VPN mode", failure);
        }
        (command @ (Command::AddSubscription(_) | Command::AddProfile(_)), result) => {
            apply_add_result(app, &command, result);
        }
    }
}

fn mode_notice(mode: VpnMode) -> &'static str {
    match mode {
        VpnMode::Xray => "VPN mode: Xray (local mixed SOCKS5/HTTP proxy)",
        VpnMode::Tun => "VPN mode: TUN",
    }
}

fn apply_failure(app: &mut App, action: &str, failure: ControlFailure) {
    match failure {
        ControlFailure::Rejected(message) => {
            app.apply_action_failure(format!("{action} failed: {message}"));
        }
        ControlFailure::Connection(message) => {
            app.apply_connection_error(message.clone());
            app.apply_action_failure(format!("{action} failed: {message}"));
        }
    }
}

fn apply_add_result(
    app: &mut App,
    command: &Command,
    result: Result<ControlSnapshot, ControlFailure>,
) {
    let what = if matches!(command, Command::AddSubscription(_)) {
        "subscription"
    } else {
        "profile"
    };
    match result {
        Ok(snapshot) => {
            app.apply_snapshot(snapshot);
            app.finish_add(true);
            app.set_notice(NoticeKind::Success, format!("{what} added"));
        }
        Err(ControlFailure::Rejected(message)) => {
            app.finish_add(false);
            app.apply_action_failure(format!("add {what} failed: {message}"));
        }
        Err(ControlFailure::Connection(message)) => {
            app.finish_add(false);
            app.apply_connection_error(message.clone());
            app.apply_action_failure(format!("add {what} failed: {message}"));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use frozen_proxy::control::{
        ConnectionsSnapshot, ProfileSnapshot, SubscriptionSnapshot, SubscriptionStatus, VpnSnapshot,
    };

    fn snapshot(active_outbound: &str) -> ControlSnapshot {
        ControlSnapshot {
            version: "0.1.0".into(),
            pid: 1,
            active_outbound: active_outbound.into(),
            inbounds: vec![],
            outbounds: vec![frozen_proxy::control::OutboundSnapshot {
                tag: "direct".into(),
                protocol: "direct".into(),
                attempts: 1,
                failures: 0,
                health: "healthy".into(),
            }],
            connections: ConnectionsSnapshot {
                active: 0,
                limit: 10,
                accepted: 1,
                rejected: 0,
                uploaded: 0,
                downloaded: 0,
                list: vec![],
            },
            vpn: VpnSnapshot {
                config_path: Some("/tmp/frozen.toml".into()),
                mode: VpnMode::Xray,
                active_profile: None,
                profiles: vec![ProfileSnapshot {
                    id: "manual-1".into(),
                    name: "Node A".into(),
                    protocol: "vless".into(),
                    source: "manual".into(),
                    subscription_id: None,
                }],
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

    #[test]
    fn result_application_updates_snapshot_notice_and_connection_state() {
        let mut app = App::new(PathBuf::from("/tmp/control.sock"));
        apply_result(
            &mut app,
            WorkerResult {
                origin: Command::Refresh,
                result: Ok(snapshot("direct")),
            },
        );
        assert!(app.connected);
        assert_eq!(app.profiles().len(), 1);

        apply_result(
            &mut app,
            WorkerResult {
                origin: Command::ActivateProfile("manual-1".into()),
                result: Ok(snapshot("vpn-manual-1")),
            },
        );
        assert_eq!(app.notice.as_ref().unwrap().text, "VPN opened: Node A");

        apply_result(
            &mut app,
            WorkerResult {
                origin: Command::CloseVpn,
                result: Ok(snapshot("direct")),
            },
        );
        assert_eq!(app.notice.as_ref().unwrap().text, "VPN closed");

        apply_result(
            &mut app,
            WorkerResult {
                origin: Command::SetMode(VpnMode::Tun),
                result: Ok(snapshot("direct")),
            },
        );
        assert_eq!(app.notice.as_ref().unwrap().text, "VPN mode: TUN");

        apply_result(
            &mut app,
            WorkerResult {
                origin: Command::SetOutbound("missing".into()),
                result: Err(ControlFailure::Rejected("unknown outbound".into())),
            },
        );
        assert!(app.connected, "server rejection is not a disconnect");
        assert!(app
            .notice
            .as_ref()
            .unwrap()
            .text
            .contains("unknown outbound"));
        assert!(app
            .notice
            .as_ref()
            .unwrap()
            .text
            .contains("switch outbound failed"));

        apply_result(
            &mut app,
            WorkerResult {
                origin: Command::Refresh,
                result: Err(ControlFailure::Connection("socket gone".into())),
            },
        );
        assert!(!app.connected);
        assert_eq!(app.connection_error.as_deref(), Some("socket gone"));
        assert_eq!(app.profiles().len(), 1, "stale snapshot remains visible");
    }

    #[test]
    fn add_results_close_or_preserve_the_plus_dialog() {
        let mut app = App::new(PathBuf::from("/tmp/control.sock"));
        apply_result(
            &mut app,
            WorkerResult {
                origin: Command::Refresh,
                result: Ok(snapshot("direct")),
            },
        );
        app.on_key(crossterm::event::KeyEvent::new(
            crossterm::event::KeyCode::Char('+'),
            crossterm::event::KeyModifiers::NONE,
        ));
        app.on_paste("https://example.com/sub");
        app.abort_add_pending();
        app.add_dialog.as_mut().unwrap().pending = true;

        apply_result(
            &mut app,
            WorkerResult {
                origin: Command::AddSubscription("https://example.com/sub".into()),
                result: Err(ControlFailure::Rejected("HTTP 403".into())),
            },
        );
        assert!(app.connected, "server rejection is not a disconnect");
        assert_eq!(
            app.add_dialog.as_ref().unwrap().input,
            "https://example.com/sub"
        );
        assert!(!app.add_dialog.as_ref().unwrap().pending);
        assert!(app.notice.as_ref().unwrap().text.contains("HTTP 403"));
    }

    #[test]
    fn add_success_closes_dialog_and_shows_notice() {
        let mut app = App::new(PathBuf::from("/tmp/control.sock"));
        apply_result(
            &mut app,
            WorkerResult {
                origin: Command::Refresh,
                result: Ok(snapshot("direct")),
            },
        );
        app.on_key(crossterm::event::KeyEvent::new(
            crossterm::event::KeyCode::Char('+'),
            crossterm::event::KeyModifiers::NONE,
        ));
        app.on_paste(
            "vless://11111111-2222-3333-4444-555555555555@example.org:443?security=tls#Node",
        );
        app.add_dialog.as_mut().unwrap().pending = true;
        apply_result(
            &mut app,
            WorkerResult {
                origin: Command::AddProfile("link".into()),
                result: Ok(snapshot("direct")),
            },
        );
        assert!(app.add_dialog.is_none());
        assert_eq!(app.notice.as_ref().unwrap().text, "profile added");
        assert!(app.connected);
    }
}
