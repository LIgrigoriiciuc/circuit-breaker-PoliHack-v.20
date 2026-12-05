//! `cb watch`: a live view of the fleet for the demo screen.

use std::io::Write;
use std::thread::sleep;
use std::time::Duration;

use crate::api::{Client, Result};
use crate::view;

const REFRESH: Duration = Duration::from_secs(1);
const GRID_COLUMNS: usize = 4;
const EVENT_COUNT: usize = 5;
const MAX_DETAIL_CHARS: usize = 70;
/// The latest alerts stay on screen after they scroll out of the events.
const ALERT_COUNT: usize = 3;
const MAX_ALERT_CHARS: usize = 120;
/// ANSI: move to the top left, then clear to the end of the screen.
const REDRAW: &str = "\x1b[H\x1b[J";
const CLEAR_ALL: &str = "\x1b[2J";

/// Redraws until interrupted. Keeps trying if the server goes away.
pub fn watch(client: &Client) {
    let mut out = anstream::stdout();
    let mut screen = CLEAR_ALL.to_string();
    loop {
        // The frame is built first and written at once, to avoid flicker.
        let frame = frame(client).unwrap_or_else(|error| format!("{error}\nRetrying..."));
        screen.push_str(REDRAW);
        screen.push_str(&frame);
        screen.push('\n');
        // A failed write only loses this frame; the next one is a second away.
        let _ = out.write_all(screen.as_bytes()).and_then(|()| out.flush());
        screen.clear();
        sleep(REFRESH);
    }
}

fn frame(client: &Client) -> Result<String> {
    let state = client.state()?;
    let events = client.events()?;

    let mut lines = vec![
        "CIRCUIT BREAKER  live view (Ctrl+C to quit)".to_string(),
        String::new(),
    ];
    for row in state.stores.chunks(GRID_COLUMNS) {
        let cells: Vec<String> = row.iter().map(view::store_cell).collect();
        lines.push(cells.join(" "));
        lines.push(String::new());
    }
    lines.push(view::budget_lines(&state));
    lines.push(String::new());
    let alerts: Vec<_> = events.iter().filter(|e| e.kind == "alert").collect();
    if !alerts.is_empty() {
        lines.push(format!("Alerts ({} in total, `cb alerts`):", alerts.len()));
        for alert in &alerts[alerts.len().saturating_sub(ALERT_COUNT)..] {
            lines.push(view::event_line(alert, MAX_ALERT_CHARS));
        }
        lines.push(String::new());
    }
    lines.push(format!("Last {EVENT_COUNT} events:"));
    let skip = events.len().saturating_sub(EVENT_COUNT);
    if events.is_empty() {
        lines.push("  none yet".to_string());
    }
    for event in &events[skip..] {
        lines.push(view::event_line(event, MAX_DETAIL_CHARS));
    }
    Ok(lines.join("\n"))
}
