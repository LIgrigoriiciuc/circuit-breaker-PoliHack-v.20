//! Terminal output. `anstream` drops the colors when output isn't a terminal.

use anstream::println;
use anstyle::{AnsiColor, Style};

use crate::api::{CommandResponse, Event, State, Store};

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
    let status = paint(status_style(&s.status), &format!("● {}", s.status));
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
    let b = &state.budget;
    let count = |status: &str| state.stores.iter().filter(|s| s.status == status).count();
    let on_off = |on: bool, yes: &str, no: &str| {
        if on {
            paint(color(AnsiColor::Green), yes)
        } else {
            paint(color(AnsiColor::Red), no)
        }
    };
    println!(
        "Stores: {} ok, {} at risk, {} recovering, {} safe mode",
        count("ok"),
        count("at_risk"),
        count("recovering"),
        count("safe_mode"),
    );
    println!(
        "Budget: {:.1} / {:.0} kW at risk | daily {:.1} / {:.0} | outside {:.0} °C | defense {} | coordinator {}",
        b.kw_at_risk,
        b.kw_limit,
        b.daily_used,
        b.daily_limit,
        state.outside_temp_c,
        on_off(state.defense_enabled, "ON", "OFF"),
        on_off(state.coordinator_online, "online", "OFFLINE"),
    );
}

pub fn print_events(events: &[Event]) {
    if events.is_empty() {
        println!("No events yet.");
        return;
    }
    for e in events {
        let kind = paint(kind_style(&e.kind), &format!("{:<20}", e.kind));
        let store = e
            .store_id
            .map_or_else(|| "-".to_string(), |id| id.to_string());
        println!(
            "{:>5}  {}  {kind} {:<15} store {store:>2}  {}: {}",
            e.id, e.ts, e.actor, e.reason, e.detail
        );
    }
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
