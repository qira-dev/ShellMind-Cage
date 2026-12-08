use crate::{ActiveSession, KillSwitch, SentinelEventFeed, SessionRegistry};
use crossterm::event::{self, Event, KeyCode, KeyEventKind};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Constraint, Direction, Layout};
use ratatui::style::{Color, Modifier, Style};
use ratatui::widgets::{Block, Borders, Cell, Paragraph, Row, Table, TableState};
use ratatui::Terminal;
use smc_core::{probe_host_capabilities, Result};
use std::io;
use std::time::Duration;
use sysinfo::{Pid, ProcessesToUpdate, System};

#[must_use]
pub fn render_snapshot_text(registry: &SessionRegistry) -> String {
    let doc = probe_host_capabilities();
    let sessions = registry.list_live().unwrap_or_default();
    let mut sys = System::new();
    sys.refresh_memory();
    let used_mb = sys.used_memory() / (1024 * 1024);
    let total_mb = sys.total_memory() / (1024 * 1024);

    let mut out = format!(
        "ShellMind Cage Sentinel — {} ({}) | Tier: {:?} | RAM: {used_mb}/{total_mb} MB | Active Cages: {}\n",
        doc.os,
        doc.arch,
        doc.enforcement_tier,
        sessions.len()
    );
    if sessions.is_empty() {
        out.push_str("  (no active caged sessions)\n");
    } else {
        for s in &sessions {
            out.push_str(&format!(
                "  {}  agent={}  pid={}  preset={}  ws={}\n",
                s.session_id,
                s.agent_name,
                s.pid,
                s.preset,
                s.workspace.display()
            ));
        }
    }
    if let Ok(feed) = SentinelEventFeed::default_feed() {
        let recent = feed.tail(5);
        if !recent.is_empty() {
            out.push_str("Recent Events:\n");
            for ev in recent {
                out.push_str(&format!(
                    "  [{}] ({}) {}\n",
                    ev.kind, ev.session_id, ev.detail
                ));
            }
        }
    }
    out
}

pub fn run_sentinel_tui(registry: SessionRegistry) -> Result<()> {
    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    let res = event_loop(&mut terminal, &registry);

    let _ = disable_raw_mode();
    let _ = execute!(terminal.backend_mut(), LeaveAlternateScreen);
    let _ = terminal.show_cursor();
    res
}

fn event_loop(
    terminal: &mut Terminal<CrosstermBackend<io::Stdout>>,
    registry: &SessionRegistry,
) -> Result<()> {
    let doc = probe_host_capabilities();
    let kill_switch = KillSwitch::new(registry.clone());
    let feed = SentinelEventFeed::default_feed().ok();
    let mut sys = System::new();
    let mut table_state = TableState::default();
    let mut pending_kill: Option<String> = None;
    let mut status_msg =
        String::from("Ready — press [q] quit, [r] refresh, [k] kill (confirm y), [K] KILL ALL");

    loop {
        let sessions: Vec<ActiveSession> = registry.list_live().unwrap_or_default();
        let events = feed.as_ref().map(|f| f.tail(6)).unwrap_or_default();
        sys.refresh_memory();
        let pids: Vec<Pid> = sessions.iter().map(|s| Pid::from_u32(s.pid)).collect();
        sys.refresh_processes(ProcessesToUpdate::Some(&pids), true);

        if sessions.is_empty() {
            table_state.select(None);
        } else if table_state.selected().is_none() {
            table_state.select(Some(0));
        }

        let used_mb = sys.used_memory() / (1024 * 1024);
        let total_mb = sys.total_memory() / (1024 * 1024);

        terminal.draw(|f| {
            let chunks = Layout::default()
                .direction(Direction::Vertical)
                .constraints([
                    Constraint::Length(3),
                    Constraint::Min(6),
                    Constraint::Length(8),
                    Constraint::Length(3),
                ])
                .split(f.area());

            let header = Paragraph::new(format!(
                " ShellMind Cage Sentinel | {} ({}) | Tier: {:?} | RAM: {used_mb}/{total_mb} MB | Active Cages: {} ",
                doc.os,
                doc.arch,
                doc.enforcement_tier,
                sessions.len()
            ))
            .style(Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD))
            .block(Block::default().borders(Borders::ALL).title(" Mission Control "));
            f.render_widget(header, chunks[0]);

            let rows: Vec<Row> = sessions
                .iter()
                .map(|s| {
                    let mem_mb = sys
                        .process(Pid::from_u32(s.pid))
                        .map(|p| p.memory() / (1024 * 1024))
                        .unwrap_or(0);
                    Row::new(vec![
                        Cell::from(s.session_id.clone()),
                        Cell::from(s.agent_name.clone()),
                        Cell::from(s.pid.to_string()),
                        Cell::from(format!("{mem_mb} MB")),
                        Cell::from(s.preset.clone()),
                        Cell::from(s.workspace.display().to_string()),
                    ])
                })
                .collect();

            let table = Table::new(
                rows,
                [
                    Constraint::Length(22),
                    Constraint::Length(14),
                    Constraint::Length(9),
                    Constraint::Length(10),
                    Constraint::Length(10),
                    Constraint::Min(20),
                ],
            )
            .header(
                Row::new(vec!["Session ID", "Agent", "PID", "RAM", "Preset", "Workspace"])
                    .style(Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)),
            )
            .block(Block::default().borders(Borders::ALL).title(" Active Caged Sessions "))
            .row_highlight_style(Style::default().bg(Color::DarkGray));

            f.render_stateful_widget(table, chunks[1], &mut table_state);

            let ev_text = if events.is_empty() {
                " (no recent egress/canary/governor events)".to_string()
            } else {
                events
                    .iter()
                    .map(|e| format!(" [{}] ({}) {}", e.kind, e.session_id, e.detail))
                    .collect::<Vec<_>>()
                    .join("\n")
            };
            let ev_panel = Paragraph::new(ev_text)
                .style(Style::default().fg(Color::White))
                .block(
                    Block::default()
                        .borders(Borders::ALL)
                        .title(" Live Event Stream "),
                );
            f.render_widget(ev_panel, chunks[2]);

            let footer = Paragraph::new(format!(" {status_msg} "))
                .style(Style::default().fg(if pending_kill.is_some() {
                    Color::Red
                } else {
                    Color::Green
                }))
                .block(Block::default().borders(Borders::ALL).title(" Controls "));
            f.render_widget(footer, chunks[3]);
        })?;

        if event::poll(Duration::from_millis(250))? {
            if let Event::Key(key) = event::read()? {
                if key.kind != KeyEventKind::Press {
                    continue;
                }
                if let Some(target_id) = pending_kill.take() {
                    if matches!(key.code, KeyCode::Char('y') | KeyCode::Char('Y')) {
                        if let Ok(rep) = kill_switch.kill_session(&target_id) {
                            status_msg = format!("KILLED {target_id} in {}ms", rep.elapsed_ms);
                        }
                    } else {
                        status_msg = "Kill cancelled".into();
                    }
                    continue;
                }
                match key.code {
                    KeyCode::Char('q') | KeyCode::Esc => break,
                    KeyCode::Char('r') => {
                        status_msg = "Refreshed live telemetry".into();
                    }
                    KeyCode::Down | KeyCode::Char('j') if !sessions.is_empty() => {
                        let i = table_state.selected().unwrap_or(0);
                        table_state.select(Some((i + 1) % sessions.len()));
                    }
                    KeyCode::Up | KeyCode::Char('p') if !sessions.is_empty() => {
                        let i = table_state.selected().unwrap_or(0);
                        table_state.select(Some((i + sessions.len() - 1) % sessions.len()));
                    }
                    KeyCode::Char('k') => {
                        if let Some(idx) = table_state.selected() {
                            if let Some(target) = sessions.get(idx) {
                                status_msg = format!(
                                    "Confirm kill {}? Press [y] to kill, any other key to cancel",
                                    target.session_id
                                );
                                pending_kill = Some(target.session_id.clone());
                            }
                        }
                    }
                    KeyCode::Char('K') => {
                        if let Ok(rep) = kill_switch.kill_all() {
                            status_msg = format!(
                                "KILL-SWITCH: terminated {} session(s) in {}ms",
                                rep.killed_sessions.len(),
                                rep.elapsed_ms
                            );
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    Ok(())
}
