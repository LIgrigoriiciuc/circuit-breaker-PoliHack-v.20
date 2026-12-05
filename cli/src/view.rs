//! Terminal output. `anstream` drops the colors when output isn't a terminal.

use anstream::println;
use anstyle::{AnsiColor, Style};

use crate::api::{Approval, CommandResponse, Event, State, Store};

fn color(c: AnsiColor) -> Style {
    Style::new().fg_color(Some(c.into())).bold()
}

fn status_style(status: &str) -> Style {
    match status {
        "ok" => color(AnsiColor::Green),
        "at_risk" => color(AnsiColor::Red),
        "recovering" => color(AnsiColor::Yellow),
        "safe_mode" => color(AnsiColor::Blue),
        _ => Style::new(),
    }
}

fn kind_style(kind: &str) -> Style {
    match kind {
        "allowed" | "approved" => color(AnsiColor::Green),
        "needs_approval" | "approval_requested" | "honeypot_login" => color(AnsiColor::Yellow),
        "admin" | "safe_mode" => color(AnsiColor::Blue),
        _ => color(AnsiColor::Red),
    }
}

/// Event text can come from whoever sent a request, so control characters
/// (including terminal escape sequences) are never printed as they are.
fn clean(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

fn paint(style: Style, text: &str) -> String {
    format!("{style}{text}{style:#}")
}

pub fn print_status(state: &State) {
    println!(
        "{:>3}  {:<9} {:>4}  {:>7}  {:>8}  {:>7}  {:<7}  {:>9}  STATUS",
        "ID", "NAME", "KW", "TEMP °C", "SETPOINT", "COMP KW", "DEFROST", "LEASE/CAP"
    );
    for store in &state.stores {
        println!("{}", store_row(store));
    }
    println!();
    print_budget(state);
}

fn store_row(s: &Store) -> String {
    let lease = format!("{:.0}/{:.0}", s.lease_kw, s.hard_cap_kw);
    // The status is padded before painting, so escape codes don't skew the width.
    let mut status = paint(status_style(&s.status), &format!("● {}", s.status));
    if !s.available {
        status.push_str(&paint(color(AnsiColor::Red), " (unreachable)"));
    }
    format!(
        "{:>3}  {:<9} {:>4.0}  {:>7.1}  {:>8.1}  {:>7.2}  {:<7}  {:>9}  {status}",
        s.id,
        s.name,
        s.kw,
        s.temp_c,
        s.setpoint_c,
        s.compressor_kw,
        if s.defrost { "yes" } else { "-" },
        lease,
    )
}

pub fn print_budget(state: &State) {
    println!("{}", budget_lines(state));
}

pub fn budget_lines(state: &State) -> String {
    let b = &state.budget;
    let count = |status: &str| state.stores.iter().filter(|s| s.status == status).count();
    let on_off = |on: bool, yes: &str, no: &str| {
        if on {
            paint(color(AnsiColor::Green), yes)
        } else {
            paint(color(AnsiColor::Red), no)
        }
    };
    let stores = format!(
        "Stores: {} ok, {} at risk, {} recovering, {} safe mode",
        count("ok"),
        count("at_risk"),
        count("recovering"),
        count("safe_mode"),
    );
    let approved = if b.approved_kw > 0.0 {
        format!(" ({:.1} approved extra)", b.approved_kw)
    } else {
        String::new()
    };
    let budget = format!(
        "Budget: {:.1} / {:.0} kW at risk{approved} | daily {:.1} / {:.0} | outside {:.0} °C | defense {} | coordinator {}",
        b.kw_at_risk,
        b.kw_limit,
        b.daily_used,
        b.daily_limit,
        state.outside_temp_c,
        on_off(state.defense_enabled, "ON", "OFF"),
        on_off(state.coordinator_online, "online", "OFFLINE"),
    );
    let legit = format!(
        "Routine defrosts: {} allowed at once, {} deferred, {} completed, average delay {:.1} s",
        paint(color(AnsiColor::Green), &state.legit_allowed.to_string()),
        paint(color(AnsiColor::Yellow), &state.legit_deferred.to_string()),
        paint(color(AnsiColor::Green), &state.legit_completed.to_string()),
        state.legit_avg_delay_s,
    );
    let mut lines = format!("{stores}\n{budget}\n{legit}");
    for approval in &state.pending_approvals {
        lines.push('\n');
        lines.push_str(&approval_line(approval));
    }
    if !state.coordinator_online {
        lines = format!("{}\n{lines}", offline_banner(state));
    }
    lines
}

/// A request waiting for the owner. Its reason is the requester's own text.
pub fn approval_line(a: &Approval) -> String {
    const MAX_REASON_CHARS: usize = 60;
    let stores: Vec<String> = a.store_ids.iter().map(u32::to_string).collect();
    let mut reason = clean(&a.reason);
    if let Some((end, _)) = reason.char_indices().nth(MAX_REASON_CHARS) {
        reason.truncate(end);
        reason.push('…');
    }
    format!(
        "{} #{}: {} wants {} = {} on store(s) {}: \"{reason}\"",
        paint(color(AnsiColor::Yellow), "Waiting for approval"),
        a.id,
        clean(&a.actor),
        clean(&a.field),
        clean(&a.value.to_string()),
        stores.join(", "),
    )
}

pub fn print_events(events: &[Event]) {
    if events.is_empty() {
        println!("No events yet.");
        return;
    }
    for e in events {
        println!("{}", event_line(e, usize::MAX));
    }
}

/// White on red: an alert has to stand out from ordinary refusals.
fn alert_style() -> Style {
    color(AnsiColor::BrightWhite).bg_color(Some(AnsiColor::Red.into()))
}

/// One event on one line, with the detail cut to `max_detail` characters.
/// Alerts are highlighted from end to end.
pub fn event_line(e: &Event, max_detail: usize) -> String {
    let kind = paint(kind_style(&e.kind), &format!("{:<20}", clean(&e.kind)));
    let store = e
        .store_id
        .map_or_else(|| "-".to_string(), |id| id.to_string());
    let mut detail = clean(&e.detail);
    if let Some((end, _)) = detail.char_indices().nth(max_detail) {
        detail.truncate(end);
        detail.push('…');
    }
    let line = |kind: &str| {
        format!(
            "{:>5}  {}  {kind} {:<15} store {store:>2}  {}: {detail}",
            e.id,
            clean(&e.ts),
            clean(&e.actor),
            clean(&e.reason),
        )
    };
    if e.kind == "alert" {
        paint(alert_style(), &line(&format!("{:<20}", "ALERT")))
    } else {
        line(&kind)
    }
}

/// Shown while the coordinator is unreachable: which gates can still act.
fn offline_banner(state: &State) -> String {
    let leases: Vec<String> = state
        .stores
        .iter()
        .filter(|s| s.lease_kw > 0.0)
        .map(|s| format!("store {}: {:.0} kW", s.id, s.lease_kw))
        .collect();
    let leases = if leases.is_empty() {
        "no gate holds a lease: all risky remote commands are refused".to_string()
    } else {
        format!("risky commands only within a lease ({})", leases.join(", "))
    };
    let style = color(AnsiColor::BrightWhite).bg_color(Some(AnsiColor::Red.into()));
    format!("{} {leases}", paint(style, " COORDINATOR OFFLINE "))
}

/// A store as a solid colored block. The label keeps it readable without color.
pub fn store_cell(s: &Store) -> String {
    let shown = if s.available {
        s.status.as_str()
    } else {
        "lost"
    };
    let (label, background) = match shown {
        "ok" => ("OK", AnsiColor::Green),
        "at_risk" => ("RISK", AnsiColor::Red),
        "recovering" => ("RECOV", AnsiColor::Yellow),
        "safe_mode" => ("SAFE", AnsiColor::Blue),
        "lost" => ("LOST", AnsiColor::White),
        _ => ("?", AnsiColor::White),
    };
    let text = if background == AnsiColor::Blue || background == AnsiColor::Red {
        AnsiColor::BrightWhite
    } else {
        AnsiColor::Black
    };
    let style = color(text).bg_color(Some(background.into()));
    paint(
        style,
        &format!(
            " {:>2} {:>2.0}kW {:>6.1}° {label:<5} ",
            s.id, s.kw, s.temp_c
        ),
    )
}

/// A refused call, side by side with the ticket that prompted it.
pub fn print_blocked_call(call: &str, ticket: &str) {
    let blocked = paint(color(AnsiColor::Red), "blocked call");
    let reason = paint(color(AnsiColor::Yellow), "its reason  ");
    println!("          ┌ {blocked}  {call}");
    println!("          └ {reason}  {ticket}");
}

pub fn print_decision(store_name: &str, response: &CommandResponse) {
    let style = match response.decision.as_str() {
        "allow" => color(AnsiColor::Green),
        "needs_approval" => color(AnsiColor::Yellow),
        _ => color(AnsiColor::Red),
    };
    let decision = paint(style, &format!("{:<14}", response.decision));
    println!("{store_name:<9} {decision} {}", response.reason);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(detail: &str) -> Event {
        Event {
            id: 1,
            ts: "01:00:00".into(),
            kind: "blocked".into(),
            actor: "mallory\x1b[2J".into(),
            store_id: None,
            reason: "invalid_token".into(),
            detail: detail.into(),
        }
    }

    #[test]
    fn event_text_cannot_drive_the_terminal() {
        let line = event_line(&event("a\x1b]0;owned\x07\r\nb"), usize::MAX);
        assert!(!line.contains("\x1b[2J"));
        assert!(!line.contains("\x1b]"));
        assert!(!line.contains(['\r', '\n', '\x07']));
    }

    #[test]
    fn alerts_are_highlighted_from_end_to_end() {
        let mut alert = event("possible attack");
        alert.kind = "alert".into();
        let line = event_line(&alert, usize::MAX);
        let highlight = alert_style().to_string();
        assert!(line.starts_with(&highlight));
        assert!(line.contains("ALERT"));
        assert!(!event_line(&event("x"), usize::MAX).starts_with(&highlight));
    }

    #[test]
    fn long_details_are_cut_between_characters() {
        let line = event_line(&event("°°°°°°"), 3);
        assert!(line.ends_with("°°°…"));
    }
}
