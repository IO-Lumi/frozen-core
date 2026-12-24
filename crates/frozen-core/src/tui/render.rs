//! Widget rendering for the FROZ TUI.

use ratatui::layout::{Alignment, Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span, Text};
use ratatui::widgets::{
    Block, Cell, Clear, Gauge, Paragraph, Row, Table, TableState, Tabs, Wrap,
};
use ratatui::Frame;

use frozen_proxy::control::{SubscriptionStatus, VpnMode};

use super::app::{App, NoticeKind, View};

const ACCENT: Color = Color::Cyan;
const MUTED: Color = Color::DarkGray;
const SUCCESS: Color = Color::Green;

pub fn render(frame: &mut Frame, app: &mut App) {
    let chunks = Layout::vertical([
        Constraint::Length(1),
        Constraint::Length(1),
        Constraint::Length(1),
        Constraint::Min(6),
        Constraint::Length(1),
        Constraint::Length(1),
    ])
    .split(frame.area());

    render_header(frame, app, chunks[0]);
    render_tabs(frame, app, chunks[1]);
    render_connection_line(frame, app, chunks[2]);
    match app.view {
        View::Vpn => render_vpn(frame, app, chunks[3]),
        View::Dashboard => render_dashboard(frame, app, chunks[3]),
        View::Outbounds => render_outbounds(frame, app, chunks[3]),
        View::Inbounds => render_inbounds(frame, app, chunks[3]),
        View::Connections => render_connections(frame, app, chunks[3]),
        View::Help => render_help(frame, app, chunks[3]),
    }
    render_hints(frame, app, chunks[4]);
    render_notice(frame, app, chunks[5]);
    if app.add_dialog.is_some() {
        render_add_dialog(frame, app, frame.area());
    }
}

fn render_header(frame: &mut Frame, app: &App, area: Rect) {
    let columns =
        Layout::horizontal([Constraint::Min(10), Constraint::Length(9)]).split(area);
    let status = if app.connected {
        Span::styled(
            "connected",
            Style::new().fg(SUCCESS).add_modifier(Modifier::BOLD),
        )
    } else if app.connection_error.is_some() {
        Span::styled(
            "disconnected",
            Style::new().fg(Color::Red).add_modifier(Modifier::BOLD),
        )
    } else {
        Span::styled(
            "connecting",
            Style::new().fg(Color::Yellow).add_modifier(Modifier::BOLD),
        )
    };
    let mut spans = vec![
        Span::styled(
            " FROZ ",
            Style::new()
                .fg(Color::Black)
                .bg(ACCENT)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(format!(" v{}  ", app.version)),
        status,
    ];
    if let Some(snapshot) = &app.snapshot {
        let vpn_state = match snapshot.vpn.active_profile.as_deref() {
            Some(_) => "open",
            None => "closed",
        };
        spans.push(Span::raw(format!(
            "  vpn: {vpn_state} ({})  engine v{}  pid {}",
            snapshot.vpn.mode.label(),
            snapshot.version,
            snapshot.pid
        )));
    }
    frame.render_widget(Paragraph::new(Line::from(spans)), columns[0]);
    let button = Paragraph::new(Line::from(Span::styled(
        " + Add ",
        Style::new()
            .fg(Color::Black)
            .bg(ACCENT)
            .add_modifier(Modifier::BOLD),
    )))
    .alignment(Alignment::Right);
    frame.render_widget(button, columns[1]);
}

fn render_tabs(frame: &mut Frame, app: &App, area: Rect) {
    let tabs = Tabs::new([
        "1 VPN",
        "2 Dashboard",
        "3 Outbounds",
        "4 Inbounds",
        "5 Connections",
        "6 Help",
    ])
    .select(app.view.index())
    .divider(" | ")
    .padding(" ", " ")
    .style(Style::new().fg(MUTED))
    .highlight_style(
        Style::new()
            .fg(Color::Black)
            .bg(ACCENT)
            .add_modifier(Modifier::BOLD),
    );
    frame.render_widget(tabs, area);
}

fn render_connection_line(frame: &mut Frame, app: &App, area: Rect) {
    let line = if app.connected {
        let engine = app
            .snapshot
            .as_ref()
            .map(|snapshot| format!("engine v{}  |  ", snapshot.version))
            .unwrap_or_default();
        Line::from(Span::styled(
            format!(" {engine}socket: {}", app.control_path),
            Style::new().fg(MUTED),
        ))
    } else if let Some(error) = &app.connection_error {
        Line::from(Span::styled(
            format!(
                " disconnected: {error}  |  socket: {}  |  retrying automatically",
                app.control_path
            ),
            Style::new().fg(Color::Red),
        ))
    } else {
        Line::from(Span::styled(
            format!(" connecting to engine at {} ...", app.control_path),
            Style::new().fg(Color::Yellow),
        ))
    };
    frame.render_widget(Paragraph::new(line), area);
}

fn panel(title: impl Into<Line<'static>>) -> Block<'static> {
    Block::bordered()
        .title(title)
        .border_style(Style::new().fg(MUTED))
        .title_style(Style::new().fg(ACCENT).add_modifier(Modifier::BOLD))
}

fn mode_description(mode: VpnMode) -> &'static str {
    match mode {
        VpnMode::Xray => "local mixed SOCKS5/HTTP proxy (Xray-compatible client endpoint)",
        VpnMode::Tun => "system TUN device (needs /dev/net/tun and CAP_NET_ADMIN)",
    }
}

fn render_vpn(frame: &mut Frame, app: &mut App, area: Rect) {
    let subscription_rows = ((app.subscriptions().len() as u16) + 3).clamp(3, 8);
    let chunks = Layout::vertical([
        Constraint::Length(5),
        Constraint::Min(4),
        Constraint::Length(subscription_rows),
    ])
    .split(area);
    render_vpn_status(frame, app, chunks[0]);
    render_profiles(frame, app, chunks[1]);
    render_subscriptions(frame, app, chunks[2]);
}

fn render_vpn_status(frame: &mut Frame, app: &App, area: Rect) {
    let active = app.active_profile_id();
    let mut headline = vec![Span::styled("state: ", Style::new().fg(MUTED))];
    match active {
        Some(id) => {
            let name = app
                .profiles()
                .iter()
                .find(|profile| profile.id == id)
                .map(|profile| profile.name.as_str())
                .unwrap_or(id);
            headline.push(Span::styled(
                "OPEN",
                Style::new().fg(SUCCESS).add_modifier(Modifier::BOLD),
            ));
            headline.push(Span::raw(format!("  profile: {name}")));
        }
        None => {
            headline.push(Span::styled(
                "CLOSED",
                Style::new().fg(Color::Yellow).add_modifier(Modifier::BOLD),
            ));
        }
    }
    let mode = app.vpn_mode();
    headline.push(Span::raw("  |  mode: "));
    headline.push(Span::styled(
        format!("[{}]", mode.label()),
        Style::new().fg(ACCENT).add_modifier(Modifier::BOLD),
    ));
    headline.push(Span::styled(
        "  (press m to switch)",
        Style::new().fg(MUTED),
    ));

    let config = app
        .vpn()
        .and_then(|vpn| vpn.config_path.as_deref())
        .unwrap_or("unknown (waiting for engine)");
    let lines = vec![
        Line::from(headline),
        Line::from(Span::styled(
            format!("{}: {}", mode.label(), mode_description(mode)),
            Style::new().fg(MUTED),
        )),
        Line::from(Span::styled(
            format!("config: {config}"),
            Style::new().fg(MUTED),
        )),
    ];
    let paragraph = Paragraph::new(Text::from(lines))
        .block(panel("VPN — Enter open/close selected profile  c close"))
        .wrap(Wrap { trim: true });
    frame.render_widget(paragraph, area);
}

fn render_profiles(frame: &mut Frame, app: &mut App, area: Rect) {
    if app.profiles().is_empty() {
        let paragraph = Paragraph::new(Line::from(Span::styled(
            "No VPN profiles yet. Press + to add a subscription URL or share link.",
            Style::new().fg(MUTED),
        )))
        .block(panel("VPN profiles — + add  Enter open/close  c close  m Xray/TUN"))
        .wrap(Wrap { trim: true });
        frame.render_widget(paragraph, area);
        return;
    }
    let active = app.active_profile_id().map(str::to_owned);
    let rows = app.profiles().iter().map(|profile| {
        let marker = if active.as_deref() == Some(profile.id.as_str()) {
            Cell::from(Span::styled("●", Style::new().fg(SUCCESS)))
        } else {
            Cell::from("")
        };
        Row::new(vec![
            marker,
            Cell::from(profile.name.clone()),
            Cell::from(profile.protocol.clone()),
            Cell::from(profile.source.clone()),
        ])
    });
    let header = Row::new(vec!["", "NAME", "PROTOCOL", "SOURCE"])
        .style(Style::new().fg(ACCENT).add_modifier(Modifier::BOLD));
    let table = Table::new(
        rows,
        [
            Constraint::Length(1),
            Constraint::Min(16),
            Constraint::Length(10),
            Constraint::Min(12),
        ],
    )
    .header(header)
    .block(panel(
        "VPN profiles — Enter open/close selected  c close  m Xray/TUN  + add",
    ))
    .column_spacing(1)
    .row_highlight_style(highlight_style())
    .highlight_symbol("> ");
    let mut state = TableState::default()
        .with_selected(Some(app.profile_index))
        .with_offset(app.profile_offset);
    frame.render_stateful_widget(table, area, &mut state);
    app.profile_offset = state.offset();
}

fn render_subscriptions(frame: &mut Frame, app: &App, area: Rect) {
    let title = format!("Subscriptions ({}) — add with +", app.subscriptions().len());
    if app.subscriptions().is_empty() {
        let paragraph = Paragraph::new(Line::from(Span::styled(
            "No subscriptions yet. Press + and paste an http(s) subscription URL.",
            Style::new().fg(MUTED),
        )))
        .block(panel(title))
        .wrap(Wrap { trim: true });
        frame.render_widget(paragraph, area);
        return;
    }
    let rows = app.subscriptions().iter().map(|sub| {
        let (state, style) = match sub.status {
            SubscriptionStatus::Loading => ("loading", Style::new().fg(Color::Yellow)),
            SubscriptionStatus::Ready => ("ready", Style::new().fg(SUCCESS)),
            SubscriptionStatus::Error => ("error", Style::new().fg(Color::Red)),
        };
        let detail = match (&sub.error, sub.status) {
            (Some(error), _) => Cell::from(Span::styled(
                error.clone(),
                Style::new().fg(Color::Red),
            )),
            (None, SubscriptionStatus::Loading) => Cell::from(Span::styled(
                "fetching…",
                Style::new().fg(Color::Yellow),
            )),
            _ => Cell::from("-"),
        };
        Row::new(vec![
            Cell::from(Span::styled(state, style)),
            Cell::from(sub.name.clone()),
            Cell::from(sub.profile_count.to_string()),
            Cell::from(sub.display_url.clone()),
            detail,
        ])
    });
    let header = Row::new(vec!["STATE", "NAME", "NODES", "ADDRESS", "DETAIL"])
        .style(Style::new().fg(ACCENT).add_modifier(Modifier::BOLD));
    let table = Table::new(
        rows,
        [
            Constraint::Length(8),
            Constraint::Min(12),
            Constraint::Length(5),
            Constraint::Min(18),
            Constraint::Min(12),
        ],
    )
    .header(header)
    .block(panel(title))
    .column_spacing(1);
    frame.render_widget(table, area);
}

fn render_add_dialog(frame: &mut Frame, app: &App, area: Rect) {
    let Some(dialog) = app.add_dialog.as_ref() else {
        return;
    };
    if area.width == 0 || area.height == 0 {
        return;
    }
    let width = area.width.saturating_sub(4).max(20).min(area.width).min(88);
    let height = area.height.min(8);
    let x = area.x + (area.width - width) / 2;
    let y = area.y + (area.height - height) / 2;
    let rect = Rect::new(x, y, width, height);
    frame.render_widget(Clear, rect);

    let max_input_chars = width.saturating_sub(8).max(12) as usize;
    let shown = tail_chars(&dialog.input, max_input_chars);
    let cursor = if dialog.pending { "" } else { "█" };
    let mut lines = vec![
        Line::from("Paste an http(s) subscription URL or a proxy share link:"),
        Line::from(Span::styled(
            format!("> {shown}{cursor}"),
            Style::new().fg(Color::White).add_modifier(Modifier::BOLD),
        )),
        Line::from(""),
    ];
    if dialog.pending {
        lines.push(Line::from(Span::styled(
            "Adding… waiting for the server",
            Style::new().fg(Color::Yellow).add_modifier(Modifier::BOLD),
        )));
    } else {
        lines.push(Line::from(Span::styled(
            "Enter add  ·  Esc cancel  ·  Ctrl+U clear  ·  paste supported",
            Style::new().fg(MUTED),
        )));
    }
    lines.push(Line::from(Span::styled(
        "Supported: vless:// vmess:// trojan:// ss:// hysteria2:// tuic://",
        Style::new().fg(MUTED),
    )));
    lines.push(Line::from(Span::styled(
        "Subscriptions are fetched over http(s); settings stay in the config file.",
        Style::new().fg(MUTED),
    )));
    let block = Block::bordered()
        .title(" + Add subscription or share link ")
        .border_style(Style::new().fg(ACCENT))
        .title_style(Style::new().fg(ACCENT).add_modifier(Modifier::BOLD));
    let paragraph = Paragraph::new(Text::from(lines))
        .block(block)
        .wrap(Wrap { trim: true });
    frame.render_widget(paragraph, rect);
}

fn tail_chars(input: &str, max_chars: usize) -> String {
    let count = input.chars().count();
    if count <= max_chars {
        input.to_string()
    } else {
        let skip = count - max_chars.saturating_sub(1);
        format!("…{}", input.chars().skip(skip).collect::<String>())
    }
}

fn render_dashboard(frame: &mut Frame, app: &App, area: Rect) {
    let rows = Layout::vertical([
        Constraint::Length(6),
        Constraint::Length(6),
        Constraint::Min(4),
    ])
    .split(area);
    let top =
        Layout::horizontal([Constraint::Percentage(50), Constraint::Percentage(50)]).split(rows[0]);
    let middle =
        Layout::horizontal([Constraint::Percentage(50), Constraint::Percentage(50)]).split(rows[1]);

    render_engine_panel(frame, app, top[0]);
    render_connections_gauge(frame, app, top[1]);
    render_traffic_panel(frame, app, middle[0]);
    render_services_panel(frame, app, middle[1]);
    render_outbound_summary(frame, app, rows[2]);
}

fn render_engine_panel(frame: &mut Frame, app: &App, area: Rect) {
    let status = if app.connected {
        Span::styled("connected", Style::new().fg(SUCCESS))
    } else if app.connection_error.is_some() {
        Span::styled("disconnected", Style::new().fg(Color::Red))
    } else {
        Span::styled("connecting", Style::new().fg(Color::Yellow))
    };
    let mut lines = vec![Line::from(vec![
        Span::styled("status: ", Style::new().fg(MUTED)),
        status,
    ])];
    if let Some(snapshot) = &app.snapshot {
        lines.push(Line::from(format!(
            "engine: v{} (pid {})",
            snapshot.version, snapshot.pid
        )));
        lines.push(Line::from(format!(
            "active outbound: {}",
            snapshot.active_outbound
        )));
    } else {
        lines.push(Line::from("engine: waiting for snapshot"));
        lines.push(Line::from("active outbound: -"));
    }
    lines.push(Line::from(format!("socket: {}", app.control_path)));
    let paragraph = Paragraph::new(Text::from(lines))
        .block(panel("Engine"))
        .wrap(Wrap { trim: true });
    frame.render_widget(paragraph, area);
}

fn render_connections_gauge(frame: &mut Frame, app: &App, area: Rect) {
    let (active, limit, accepted, rejected) = app
        .snapshot
        .as_ref()
        .map(|snapshot| {
            (
                snapshot.connections.active,
                snapshot.connections.limit,
                snapshot.connections.accepted,
                snapshot.connections.rejected,
            )
        })
        .unwrap_or((0, 0, 0, 0));
    let ratio = if limit == 0 {
        0.0
    } else {
        (active as f64 / limit as f64).clamp(0.0, 1.0)
    };
    let label =
        format!("{active} / {limit} active  |  accepted {accepted}  |  rejected {rejected}");
    let gauge = Gauge::default()
        .block(panel("Connections"))
        .gauge_style(Style::new().fg(ACCENT).bg(Color::DarkGray))
        .ratio(ratio)
        .label(label);
    frame.render_widget(gauge, area);
}

fn render_traffic_panel(frame: &mut Frame, app: &App, area: Rect) {
    let lines = match &app.snapshot {
        Some(snapshot) => vec![
            Line::from(format!(
                "uploaded:   {}",
                human_bytes(snapshot.connections.uploaded)
            )),
            Line::from(format!(
                "downloaded: {}",
                human_bytes(snapshot.connections.downloaded)
            )),
            Line::from(format!(
                "total:      {}",
                human_bytes(
                    snapshot
                        .connections
                        .uploaded
                        .saturating_add(snapshot.connections.downloaded)
                )
            )),
            Line::from(format!(
                "accepted:   {}  |  rejected: {}",
                snapshot.connections.accepted, snapshot.connections.rejected
            )),
        ],
        None => vec![Line::from("no traffic data yet")],
    };
    let paragraph = Paragraph::new(Text::from(lines))
        .block(panel("Traffic"))
        .wrap(Wrap { trim: true });
    frame.render_widget(paragraph, area);
}

fn render_services_panel(frame: &mut Frame, app: &App, area: Rect) {
    let lines = match &app.snapshot {
        Some(snapshot) => {
            let healthy = snapshot
                .outbounds
                .iter()
                .filter(|outbound| outbound.health == "healthy")
                .count();
            let failing = snapshot
                .outbounds
                .iter()
                .filter(|outbound| outbound.health == "failing")
                .count();
            let vpn_state = match snapshot.vpn.active_profile.as_deref() {
                Some(id) => {
                    let name = snapshot
                        .vpn
                        .profiles
                        .iter()
                        .find(|profile| profile.id == id)
                        .map(|profile| profile.name.as_str())
                        .unwrap_or(id);
                    format!("open ({name})")
                }
                None => "closed".to_string(),
            };
            vec![
                Line::from(format!(
                    "outbounds: {} ({} healthy, {} failing)",
                    snapshot.outbounds.len(),
                    healthy,
                    failing
                )),
                Line::from(format!("inbounds:  {}", snapshot.inbounds.len())),
                Line::from(format!(
                    "VPN: {vpn_state}  |  mode: {}",
                    snapshot.vpn.mode.label()
                )),
                Line::from(format!("active outbound: {}", snapshot.active_outbound)),
            ]
        }
        None => vec![Line::from("no service data yet")],
    };
    let paragraph = Paragraph::new(Text::from(lines))
        .block(panel("Services"))
        .wrap(Wrap { trim: true });
    frame.render_widget(paragraph, area);
}

fn render_outbound_summary(frame: &mut Frame, app: &App, area: Rect) {
    if app.outbounds().is_empty() {
        let paragraph = Paragraph::new(Span::styled(
            "No outbounds registered yet.",
            Style::new().fg(MUTED),
        ))
        .block(panel("Outbounds — press 3 to manage"));
        frame.render_widget(paragraph, area);
        return;
    }
    let active = app
        .snapshot
        .as_ref()
        .map(|snapshot| snapshot.active_outbound.as_str())
        .unwrap_or("");
    let rows = app.outbounds().iter().map(|outbound| {
        let marker = if outbound.tag == active {
            Cell::from(Span::styled("●", Style::new().fg(SUCCESS)))
        } else {
            Cell::from("")
        };
        Row::new(vec![
            marker,
            Cell::from(outbound.tag.clone()),
            Cell::from(outbound.protocol.clone()),
            Cell::from(Span::styled(
                outbound.health.clone(),
                health_style(&outbound.health),
            )),
            Cell::from(outbound.attempts.to_string()),
            Cell::from(outbound.failures.to_string()),
        ])
    });
    let header = Row::new(vec![
        "", "TAG", "PROTOCOL", "HEALTH", "ATTEMPTS", "FAILURES",
    ])
    .style(Style::new().fg(ACCENT).add_modifier(Modifier::BOLD));
    let table = Table::new(
        rows,
        [
            Constraint::Length(1),
            Constraint::Min(10),
            Constraint::Length(10),
            Constraint::Length(9),
            Constraint::Length(9),
            Constraint::Length(9),
        ],
    )
    .header(header)
    .block(panel("Outbounds — press 3 to manage"))
    .column_spacing(1);
    frame.render_widget(table, area);
}

fn render_outbounds(frame: &mut Frame, app: &mut App, area: Rect) {
    if app.outbounds().is_empty() {
        let paragraph = Paragraph::new(Span::styled(
            "No outbounds registered.",
            Style::new().fg(MUTED),
        ))
        .block(panel("Outbounds"));
        frame.render_widget(paragraph, area);
        return;
    }
    let active = app
        .snapshot
        .as_ref()
        .map(|snapshot| snapshot.active_outbound.as_str())
        .unwrap_or("");
    let rows = app.outbounds().iter().map(|outbound| {
        let marker = if outbound.tag == active {
            Cell::from(Span::styled("●", Style::new().fg(SUCCESS)))
        } else {
            Cell::from("")
        };
        Row::new(vec![
            marker,
            Cell::from(outbound.tag.clone()),
            Cell::from(outbound.protocol.clone()),
            Cell::from(Span::styled(
                outbound.health.clone(),
                health_style(&outbound.health),
            )),
            Cell::from(outbound.attempts.to_string()),
            Cell::from(outbound.failures.to_string()),
        ])
    });
    let header = Row::new(vec![
        "", "TAG", "PROTOCOL", "HEALTH", "ATTEMPTS", "FAILURES",
    ])
    .style(Style::new().fg(ACCENT).add_modifier(Modifier::BOLD))
    .bottom_margin(0);
    let table = Table::new(
        rows,
        [
            Constraint::Length(1),
            Constraint::Min(14),
            Constraint::Length(12),
            Constraint::Length(9),
            Constraint::Length(9),
            Constraint::Length(9),
        ],
    )
    .header(header)
    .block(panel("Outbounds — Enter switches active outbound (VPN tab recommended)"))
    .column_spacing(1)
    .row_highlight_style(highlight_style())
    .highlight_symbol("> ");
    let mut state = TableState::default()
        .with_selected(Some(app.outbound_index))
        .with_offset(app.outbound_offset);
    frame.render_stateful_widget(table, area, &mut state);
    app.outbound_offset = state.offset();
}

fn render_inbounds(frame: &mut Frame, app: &mut App, area: Rect) {
    if app.inbounds().is_empty() {
        let paragraph = Paragraph::new(Span::styled(
            "No inbounds registered. Open a VPN profile on the VPN tab.",
            Style::new().fg(MUTED),
        ))
        .block(panel("Inbounds"));
        frame.render_widget(paragraph, area);
        return;
    }
    let rows = app.inbounds().iter().map(|inbound| {
        Row::new(vec![
            Cell::from(inbound.id.to_string()),
            Cell::from(inbound.tag.clone()),
            Cell::from(inbound.protocol.clone()),
            Cell::from(inbound.listen.clone()),
            Cell::from(if inbound.udp { "yes" } else { "no" }),
        ])
    });
    let header = Row::new(vec!["ID", "TAG", "PROTOCOL", "LISTEN", "UDP"])
        .style(Style::new().fg(ACCENT).add_modifier(Modifier::BOLD));
    let table = Table::new(
        rows,
        [
            Constraint::Length(6),
            Constraint::Min(14),
            Constraint::Length(12),
            Constraint::Min(18),
            Constraint::Length(5),
        ],
    )
    .header(header)
    .block(panel("Inbounds (read-only)"))
    .column_spacing(1)
    .row_highlight_style(highlight_style())
    .highlight_symbol("> ");
    let mut state = TableState::default()
        .with_selected(Some(app.inbound_index))
        .with_offset(app.inbound_offset);
    frame.render_stateful_widget(table, area, &mut state);
    app.inbound_offset = state.offset();
}

fn render_connections(frame: &mut Frame, app: &mut App, area: Rect) {
    if app.connections().is_empty() {
        let paragraph = Paragraph::new(Span::styled(
            "No active connections.",
            Style::new().fg(MUTED),
        ))
        .block(panel("Connections"));
        frame.render_widget(paragraph, area);
        return;
    }
    let rows = app.connections().iter().map(|connection| {
        Row::new(vec![
            Cell::from(connection.id.to_string()),
            Cell::from(connection.inbound_tag.clone()),
            Cell::from(connection.network.clone().unwrap_or_else(|| "-".into())),
            Cell::from(connection.source.clone()),
            Cell::from(connection.destination.clone().unwrap_or_else(|| "-".into())),
            Cell::from(
                connection
                    .outbound_tag
                    .clone()
                    .unwrap_or_else(|| "-".into()),
            ),
            Cell::from(human_bytes(connection.uploaded)),
            Cell::from(human_bytes(connection.downloaded)),
        ])
    });
    let header = Row::new(vec![
        "ID",
        "INBOUND",
        "NET",
        "SOURCE",
        "DESTINATION",
        "OUTBOUND",
        "UP",
        "DOWN",
    ])
    .style(Style::new().fg(ACCENT).add_modifier(Modifier::BOLD));
    let table = Table::new(
        rows,
        [
            Constraint::Length(5),
            Constraint::Min(8),
            Constraint::Length(4),
            Constraint::Min(12),
            Constraint::Min(12),
            Constraint::Min(8),
            Constraint::Length(8),
            Constraint::Length(8),
        ],
    )
    .header(header)
    .block(panel("Connections — x closes selected connection"))
    .column_spacing(1)
    .row_highlight_style(highlight_style())
    .highlight_symbol("> ");
    let mut state = TableState::default()
        .with_selected(Some(app.connection_index))
        .with_offset(app.connection_offset);
    frame.render_stateful_widget(table, area, &mut state);
    app.connection_offset = state.offset();
}

fn render_help(frame: &mut Frame, app: &App, area: Rect) {
    let config = app
        .vpn()
        .and_then(|vpn| vpn.config_path.as_deref())
        .unwrap_or("$XDG_CONFIG_HOME/frozen-core/config.toml");
    let lines = vec![
        Line::from(vec![
            Span::styled(
                "FROZ ",
                Style::new().fg(ACCENT).add_modifier(Modifier::BOLD),
            ),
            Span::raw(format!("v{} — frozen-core terminal frontend", app.version)),
        ]),
        Line::from(format!("Control socket: {}", app.control_path)),
        Line::from(format!("Config file: {config}")),
        Line::from(""),
        Line::from(Span::styled(
            "Navigation",
            Style::new().fg(ACCENT).add_modifier(Modifier::BOLD),
        )),
        Line::from("  Tab / Right, Shift+Tab / Left   next / previous view"),
        Line::from(
            "  1..6                           VPN, Dashboard, Outbounds, Inbounds, Connections, Help",
        ),
        Line::from("  Up/Down or k/j, PgUp/PgDn      move selection"),
        Line::from("  Home/End or g/G                first / last item"),
        Line::from("  + (or the + Add button)        add a subscription URL or share link"),
        Line::from("  r                              refresh snapshot"),
        Line::from("  ?                              toggle this help"),
        Line::from("  q or Ctrl+C                    quit"),
        Line::from(""),
        Line::from(Span::styled(
            "VPN tab",
            Style::new().fg(ACCENT).add_modifier(Modifier::BOLD),
        )),
        Line::from("  Enter                          open selected profile, or close the active VPN"),
        Line::from("  c                              close the active VPN (route direct again)"),
        Line::from("  m                              switch mode: Xray (mixed proxy) / TUN"),
        Line::from("  +                              add what was pasted (subscription URL or link)"),
        Line::from("  Xray mode is the native local mixed SOCKS5/HTTP proxy; it does not run an external Xray binary."),
        Line::from("  TUN mode needs /dev/net/tun and CAP_NET_ADMIN; failures leave the VPN closed."),
        Line::from(""),
        Line::from(Span::styled(
            "Other actions",
            Style::new().fg(ACCENT).add_modifier(Modifier::BOLD),
        )),
        Line::from("  Outbounds: Enter               switch the active outbound"),
        Line::from("  Connections: x or Delete       close the selected connection"),
        Line::from(""),
        Line::from(Span::styled(
            "Settings",
            Style::new().fg(ACCENT).add_modifier(Modifier::BOLD),
        )),
        Line::from("  Settings live in the TOML config file shown above (mode is also saved by m)."),
        Line::from("  Edit listen, [tun] options and manual [[profiles]]/[[subscriptions]] there, then restart."),
        Line::from("  The config file is written with owner-only permissions (0600); URLs are never shown in full."),
        Line::from(""),
        Line::from(Span::styled(
            "Development",
            Style::new().fg(ACCENT).add_modifier(Modifier::BOLD),
        )),
        Line::from("  froz --tui                     open in a new terminal window"),
        Line::from("  froz --tui --foreground        run in this terminal; never spawn a window"),
        Line::from("  cargo tui                      build and launch FROZ in a new terminal"),
        Line::from("  FROZ_TERMINAL / TERMINAL       preferred terminal emulator command"),
    ];
    let paragraph = Paragraph::new(Text::from(lines))
        .block(panel("Help"))
        .wrap(Wrap { trim: true });
    frame.render_widget(paragraph, area);
}

fn render_hints(frame: &mut Frame, app: &App, area: Rect) {
    let hint = match app.view {
        View::Vpn => {
            " Up/Down select  Enter open/close  c close  m Xray/TUN  + add  r refresh  ? help  q quit"
        }
        View::Dashboard => " Tab/1-6 views  + add  r refresh  ? help  q quit",
        View::Outbounds => {
            " Up/Down or j/k select  Enter switch outbound  Tab views  r refresh  ? help  q quit"
        }
        View::Inbounds => " Up/Down or j/k select  Tab views  r refresh  ? help  q quit",
        View::Connections => {
            " Up/Down or j/k select  x close connection  Tab views  r refresh  ? help  q quit"
        }
        View::Help => " ? / Esc back  q quit",
    };
    let paragraph = Paragraph::new(Line::from(Span::styled(hint, Style::new().fg(MUTED))));
    frame.render_widget(paragraph, area);
}

fn render_notice(frame: &mut Frame, app: &App, area: Rect) {
    if let Some(notice) = &app.notice {
        let (color, prefix) = match notice.kind {
            NoticeKind::Info => (Color::Cyan, "i"),
            NoticeKind::Success => (SUCCESS, "*"),
            NoticeKind::Error => (Color::Red, "!"),
        };
        let paragraph = Paragraph::new(Line::from(Span::styled(
            format!(" {prefix} {}", notice.text),
            Style::new().fg(color).add_modifier(Modifier::BOLD),
        )));
        frame.render_widget(paragraph, area);
    } else if app.connected {
        let paragraph = Paragraph::new(Line::from(Span::styled(" Ready", Style::new().fg(MUTED))));
        frame.render_widget(paragraph, area);
    }
}

fn health_style(health: &str) -> Style {
    match health {
        "healthy" => Style::new().fg(SUCCESS),
        "failing" => Style::new().fg(Color::Red),
        _ => Style::new().fg(Color::Yellow),
    }
}

fn highlight_style() -> Style {
    Style::new()
        .fg(Color::Black)
        .bg(ACCENT)
        .add_modifier(Modifier::BOLD)
}

pub fn human_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    format!("{value:.2} {}", UNITS[unit])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tui::app::App;
    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
    use frozen_proxy::control::{
        ConnectionSnapshot, ConnectionsSnapshot, ControlSnapshot, InboundSnapshot, OutboundSnapshot,
        ProfileSnapshot, SubscriptionSnapshot, SubscriptionStatus, VpnMode, VpnSnapshot,
    };
    use ratatui::backend::TestBackend;
    use ratatui::Terminal;
    use std::path::PathBuf;

    fn snapshot() -> ControlSnapshot {
        ControlSnapshot {
            version: "0.1.0".into(),
            pid: 4242,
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
                    attempts: 5,
                    failures: 0,
                    health: "healthy".into(),
                },
                OutboundSnapshot {
                    tag: "vpn-manual-1".into(),
                    protocol: "vless".into(),
                    attempts: 3,
                    failures: 2,
                    health: "failing".into(),
                },
            ],
            connections: ConnectionsSnapshot {
                active: 1,
                limit: 4096,
                accepted: 10,
                rejected: 1,
                uploaded: 2048,
                downloaded: 1048576,
                list: vec![ConnectionSnapshot {
                    id: 7,
                    inbound_tag: "mixed-in".into(),
                    source: "127.0.0.1:50000".into(),
                    network: Some("tcp".into()),
                    destination: Some("example.com:443".into()),
                    outbound_tag: Some("direct".into()),
                    uploaded: 1024,
                    downloaded: 2048,
                }],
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

    fn render_to_string(app: &mut App, width: u16, height: u16) -> String {
        let backend = TestBackend::new(width, height);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal.draw(|frame| render(frame, app)).unwrap();
        format!("{}", terminal.backend())
    }

    fn key(code: KeyCode) -> KeyEvent {
        KeyEvent::new(code, KeyModifiers::NONE)
    }

    #[test]
    fn human_bytes_formats_binary_units() {
        assert_eq!(human_bytes(0), "0 B");
        assert_eq!(human_bytes(1023), "1023 B");
        assert_eq!(human_bytes(1024), "1.00 KiB");
        assert_eq!(human_bytes(1536), "1.50 KiB");
        assert_eq!(human_bytes(1024 * 1024), "1.00 MiB");
        assert_eq!(human_bytes(5 * 1024 * 1024 * 1024), "5.00 GiB");
    }

    #[test]
    fn all_views_render_connected_snapshot() {
        let mut app = App::new(PathBuf::from("/run/user/1000/frozen-core/control.sock"));
        app.apply_snapshot(snapshot());

        let vpn = render_to_string(&mut app, 110, 30);
        assert!(vpn.contains("FROZ"), "{vpn}");
        assert!(vpn.contains("+ Add"), "{vpn}");
        assert!(vpn.contains("connected"), "{vpn}");
        assert!(vpn.contains("CLOSED"), "{vpn}");
        assert!(vpn.contains("Xray"), "{vpn}");
        assert!(vpn.contains("Node A"), "{vpn}");
        assert!(vpn.contains("Node B"), "{vpn}");
        assert!(vpn.contains("Provider"), "{vpn}");
        assert!(vpn.contains("https://sub.example.com/…"), "{vpn}");
        assert!(vpn.contains("/home/u/.config/frozen-core/config.toml"), "{vpn}");

        app.view = View::Dashboard;
        let dashboard = render_to_string(&mut app, 110, 30);
        assert!(dashboard.contains("direct"), "{dashboard}");
        assert!(dashboard.contains("1.00 MiB"), "{dashboard}");
        assert!(dashboard.contains("Outbounds"), "{dashboard}");
        assert!(dashboard.contains("VPN: closed"), "{dashboard}");

        app.view = View::Outbounds;
        let outbounds = render_to_string(&mut app, 100, 24);
        assert!(outbounds.contains("vpn-manual-1"), "{outbounds}");
        assert!(outbounds.contains("failing"), "{outbounds}");
        assert!(outbounds.contains("Enter switches"), "{outbounds}");

        app.view = View::Inbounds;
        let inbounds = render_to_string(&mut app, 100, 24);
        assert!(inbounds.contains("mixed-in"), "{inbounds}");
        assert!(inbounds.contains("127.0.0.1:1080"), "{inbounds}");

        app.view = View::Connections;
        let connections = render_to_string(&mut app, 110, 24);
        assert!(connections.contains("example.com:443"), "{connections}");
        assert!(connections.contains("x closes"), "{connections}");

        app.view = View::Help;
        let help = render_to_string(&mut app, 110, 36);
        assert!(help.contains("Navigation"), "{help}");
        assert!(help.contains("--foreground"), "{help}");
        assert!(help.contains("Xray"), "{help}");
        assert!(help.contains("Config file:"), "{help}");
    }

    #[test]
    fn vpn_open_and_subscription_states_render_clearly() {
        let mut app = App::new(PathBuf::from("/tmp/control.sock"));
        let mut open = snapshot();
        open.vpn.active_profile = Some("manual-1".into());
        open.active_outbound = "vpn-manual-1".into();
        open.vpn.mode = VpnMode::Tun;
        open.vpn.subscriptions = vec![
            SubscriptionSnapshot {
                id: "sub-1".into(),
                name: "Provider".into(),
                display_url: "https://sub.example.com/…".into(),
                status: SubscriptionStatus::Loading,
                profile_count: 0,
                error: None,
            },
            SubscriptionSnapshot {
                id: "sub-2".into(),
                name: "Other".into(),
                display_url: "https://other.example/…".into(),
                status: SubscriptionStatus::Error,
                profile_count: 0,
                error: Some("HTTP 403".into()),
            },
        ];
        app.apply_snapshot(open);
        let rendered = render_to_string(&mut app, 120, 32);
        assert!(rendered.contains("OPEN"), "{rendered}");
        assert!(rendered.contains("Node A"), "{rendered}");
        assert!(rendered.contains("[TUN]"), "{rendered}");
        assert!(rendered.contains("loading"), "{rendered}");
        assert!(rendered.contains("error"), "{rendered}");
        assert!(rendered.contains("HTTP 403"), "{rendered}");
        assert!(rendered.contains("vpn: open (TUN)"), "{rendered}");
    }

    #[test]
    fn add_dialog_renders_input_pending_state_and_tail() {
        let mut app = App::new(PathBuf::from("/tmp/control.sock"));
        app.apply_snapshot(snapshot());
        app.on_key(key(KeyCode::Char('+')));
        app.on_paste("https://example.com/sub?token=SECRET");
        let rendered = render_to_string(&mut app, 100, 30);
        assert!(rendered.contains("Add subscription or share link"), "{rendered}");
        assert!(rendered.contains("https://example.com/sub?token=SECRET"), "{rendered}");
        assert!(rendered.contains("Enter add"), "{rendered}");

        // While pending, editing keys are ignored and the waiting line is shown.
        app.on_key(key(KeyCode::Enter));
        app.on_key(key(KeyCode::Char('x')));
        let pending = render_to_string(&mut app, 100, 30);
        assert!(pending.contains("Adding…"), "{pending}");
        assert!(!pending.contains("SECRETx"), "{pending}");

        // A long pasted URL is tail-truncated in the small dialog.
        let mut long_app = App::new(PathBuf::from("/tmp/control.sock"));
        long_app.apply_snapshot(snapshot());
        long_app.on_key(key(KeyCode::Char('+')));
        let long = format!("https://example.com/{}", "a".repeat(300));
        assert!(long_app.on_paste(&long));
        let rendered = render_to_string(&mut long_app, 60, 20);
        assert!(rendered.contains('…'), "{rendered}");
        assert!(!rendered.contains(&"a".repeat(150)), "should show only tail");
    }

    #[test]
    fn disconnected_and_empty_states_render_clearly() {
        let mut app = App::new(PathBuf::from("/tmp/control.sock"));
        let connecting = render_to_string(&mut app, 90, 22);
        assert!(connecting.contains("connecting"), "{connecting}");
        assert!(connecting.contains("+ Add"), "{connecting}");

        app.apply_connection_error("No such file or directory");
        let disconnected = render_to_string(&mut app, 120, 22);
        assert!(disconnected.contains("disconnected"), "{disconnected}");
        assert!(disconnected.contains("No such file"), "{disconnected}");
        assert!(
            disconnected.contains("retrying automatically"),
            "{disconnected}"
        );

        for view in [View::Vpn, View::Outbounds, View::Inbounds, View::Connections] {
            app.view = view;
            let text = render_to_string(&mut app, 80, 20);
            assert!(text.contains("No "), "view {view:?}: {text}");
        }
        app.view = View::Vpn;
        let empty = render_to_string(&mut app, 80, 20);
        assert!(empty.contains("Press +"), "{empty}");
    }

    #[test]
    fn notice_banner_reflects_kind_and_narrow_layout_does_not_panic() {
        let mut app = App::new(PathBuf::from("/tmp/control.sock"));
        app.apply_snapshot(snapshot());
        app.set_notice(NoticeKind::Success, "VPN mode: TUN");
        let rendered = render_to_string(&mut app, 60, 20);
        assert!(rendered.contains("VPN mode: TUN"), "{rendered}");

        for view in View::ALL {
            app.view = view;
            let _ = render_to_string(&mut app, 20, 6);
            let _ = render_to_string(&mut app, 5, 3);
        }
        app.add_dialog = Some(crate::tui::app::AddDialog {
            input: "vless://example".into(),
            pending: false,
        });
        let _ = render_to_string(&mut app, 20, 6);
        let _ = render_to_string(&mut app, 2, 2);
    }
}
