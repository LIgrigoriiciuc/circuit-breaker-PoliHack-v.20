//! A fake controller login that no honest user has a reason to visit, and the
//! graduated response to what happens there.
//!
//! 1. Login only: alert, nothing blocked.
//! 2. Login and a sensitive change: if the login used a real credential, revoke
//!    it and put the stores it could reach into safe mode.
//! 3. The AI trap tool is handled by the gate.
//! 4. Several signals close together: the whole fleet goes into safe mode.

use std::collections::VecDeque;

use crate::gate;
use crate::state::{ActorType, AppState, EventKind};

pub const LOGIN_PAGE: &str = include_str!("honeypot_pages/login.html");
pub const PANEL_PAGE: &str = include_str!("honeypot_pages/panel.html");
pub const DONE_PAGE: &str = include_str!("honeypot_pages/done.html");

/// Signals this close together count as one attack (60 s).
const SIGNAL_WINDOW_TICKS: u64 = 120;
/// Old fake sessions are forgotten, so visitors can't fill the memory.
const MAX_SESSIONS: usize = 200;
/// Longest piece of visitor input copied into the log.
const MAX_INPUT_CHARS: usize = 40;

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Signal {
    HoneypotChange,
    InconsistentReading,
}

/// Whose real credential was typed into the fake login, if anyone's.
type Identity = Option<(&'static str, ActorType)>;

#[derive(Debug, Default)]
pub struct Honeypot {
    sessions: VecDeque<(String, Identity)>,
    signals: Vec<(u64, Signal)>,
}

impl Honeypot {
    pub fn forget_signals(&mut self) {
        self.signals.clear();
    }
}

/// Step 1. Every login "succeeds". The password is never stored or logged.
pub fn login(state: &mut AppState, session: String, username: &str, password: &str) {
    let identity = gate::identify(username, password);
    let (actor, actor_type) = describe(identity);
    let (reason, detail) = match identity {
        Some(_) => (
            "real_credentials",
            format!("fake controller login with the real credentials of {actor}"),
        ),
        None => (
            "unknown_credentials",
            format!(
                "fake controller login as \"{}\", which matches no real credential",
                shorten(username)
            ),
        ),
    };
    state.log_event(
        EventKind::HoneypotLogin,
        actor,
        actor_type,
        None,
        reason,
        detail,
    );

    let sessions = &mut state.honeypot.sessions;
    if sessions.len() == MAX_SESSIONS {
        sessions.pop_front();
    }
    sessions.push_back((session, identity));
}

/// Step 2. A change attempted on the fake controller.
pub fn change(state: &mut AppState, session: Option<&str>, field: &str, value: &str) {
    let identity = session.and_then(|id| {
        let known = state.honeypot.sessions.iter().find(|(s, _)| s == id);
        known.and_then(|&(_, identity)| identity)
    });
    let (actor, actor_type) = describe(identity);
    let what = format!("{} = {}", shorten(field), shorten(value));

    if !gate::is_sensitive(field) {
        state.log_event(
            EventKind::HoneypotLogin,
            actor,
            actor_type,
            None,
            "harmless_probe",
            format!("harmless change on the fake controller: {what}"),
        );
        return;
    }

    let note = match identity {
        Some(_) => "",
        None => " (no real credential to revoke: alert only)",
    };
    state.log_event(
        EventKind::HoneypotChange,
        actor,
        actor_type,
        None,
        "sensitive_change",
        format!("sensitive change on the fake controller: {what}{note}"),
    );

    // Without a real credential there is nobody to lock out, and letting
    // anonymous visitors raise the alarm would let them freeze the fleet.
    let Some((actor, actor_type)) = identity else {
        return;
    };
    if !state.defense_enabled {
        return;
    }

    // The owner keeps the token: it is what unlocks the fleet afterwards.
    if actor != "owner" && !state.revoked_actors.contains(actor) {
        state.revoke_token(actor, actor_type, "honeypot_change");
    }
    let locked = state.enter_safe_mode(|s| s.reachable_by.iter().any(|a| a == actor));
    if locked > 0 {
        log_safe_mode(
            state,
            "honeypot_change",
            format!("{locked} store(s) reachable by {actor}: remote changes blocked"),
        );
    }
    record_signal(state, Signal::HoneypotChange);
}

/// Step 4. Remembers a signal and locks the whole fleet if they pile up:
/// two honeypot changes, or one and a physically inconsistent reading.
pub fn record_signal(state: &mut AppState, signal: Signal) {
    if !state.defense_enabled {
        return;
    }
    let now = state.tick;
    let signals = &mut state.honeypot.signals;
    signals.push((now, signal));
    signals.retain(|&(tick, _)| now - tick <= SIGNAL_WINDOW_TICKS);

    let count = |wanted| signals.iter().filter(|&&(_, s)| s == wanted).count();
    let changes = count(Signal::HoneypotChange);
    let readings = count(Signal::InconsistentReading);
    if changes < 2 && (changes == 0 || readings == 0) {
        return;
    }
    if state.enter_safe_mode(|_| true) > 0 {
        log_safe_mode(
            state,
            "multiple_signals",
            format!(
                "{changes} honeypot change(s) and {readings} inconsistent reading(s) within 60 s: \
                 whole fleet in safe mode"
            ),
        );
    }
}

fn log_safe_mode(state: &mut AppState, reason: &str, detail: String) {
    state.log_event(EventKind::SafeMode, "system", None, None, reason, detail);
}

fn describe(identity: Identity) -> (&'static str, Option<ActorType>) {
    match identity {
        Some((actor, actor_type)) => (actor, Some(actor_type)),
        None => ("unknown", None),
    }
}

fn shorten(input: &str) -> String {
    input
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_INPUT_CHARS)
        .collect()
}

#[cfg(test)]
mod tests {
    use rand::{rngs::StdRng, SeedableRng};
    use serde_json::json;

    use super::*;
    use crate::gate::{Command, Decision};
    use crate::state::Status;
    use crate::{coordinator, test_fleet};

    fn run(state: &mut AppState, ticks: u64) {
        let mut rng = StdRng::seed_from_u64(1);
        for _ in 0..ticks {
            test_fleet::tick(state, &mut rng);
            coordinator::observe(state);
        }
    }

    fn visit(state: &mut AppState, username: &str, password: &str) {
        let session = format!("s{}", state.events.len());
        login(state, session.clone(), username, password);
        change(state, Some(&session), "setpoint", "5");
    }

    fn defrost(
        state: &mut AppState,
        actor: &str,
        token: &str,
        store_id: u32,
    ) -> (Decision, String) {
        let response = gate::handle(
            state,
            &Command {
                actor: actor.into(),
                actor_type: ActorType::Human,
                token: token.into(),
                store_id,
                store_ids: Vec::new(),
                reason: None,
                field: "defrost".into(),
                value: json!(true),
                duration_ticks: None,
                ticket: None,
            },
        );
        (response.decision, response.reason)
    }

    fn safe_mode_ids(state: &AppState) -> Vec<u32> {
        state
            .stores
            .iter()
            .filter(|s| s.status == Status::SafeMode)
            .map(|s| s.id)
            .collect()
    }

    fn count(state: &AppState, kind: EventKind) -> usize {
        state.events.iter().filter(|e| e.kind == kind).count()
    }

    #[test]
    fn login_alone_only_raises_an_alert() {
        let mut state = AppState::new();
        login(&mut state, "a".into(), "contractor_ion", "tok-ion");
        assert_eq!(count(&state, EventKind::HoneypotLogin), 1);
        assert!(state.revoked_actors.is_empty());
        assert!(safe_mode_ids(&state).is_empty());
        assert_eq!(
            defrost(&mut state, "contractor_ion", "tok-ion", 1).0,
            Decision::Allow
        );
    }

    #[test]
    fn change_with_a_stolen_token_locks_only_what_it_could_reach() {
        let mut state = AppState::new();
        visit(&mut state, "contractor_ion", "tok-ion");

        assert_eq!(count(&state, EventKind::HoneypotChange), 1);
        assert_eq!(safe_mode_ids(&state), (1..=10).collect::<Vec<_>>());
        assert_eq!(
            defrost(&mut state, "contractor_ion", "tok-ion", 1).1,
            "token_revoked"
        );
        assert_eq!(
            defrost(&mut state, "contractor_ana", "tok-ana", 13).0,
            Decision::Allow
        );
        assert_eq!(
            defrost(&mut state, "owner", "tok-owner", 1).1,
            "store_in_safe_mode"
        );
    }

    #[test]
    fn visitors_without_a_real_credential_cannot_lock_anything() {
        let mut state = AppState::new();
        for _ in 0..5 {
            visit(&mut state, "contractor_ana", "guess");
        }
        change(&mut state, None, "defrost", "true");
        change(&mut state, Some("made-up"), "defrost", "true");
        assert_eq!(count(&state, EventKind::HoneypotChange), 7);
        assert!(state.revoked_actors.is_empty());
        assert!(safe_mode_ids(&state).is_empty());
    }

    #[test]
    fn a_harmless_change_does_not_escalate() {
        let mut state = AppState::new();
        login(&mut state, "a".into(), "contractor_ion", "tok-ion");
        change(&mut state, Some("a"), "display_language", "ro");
        assert!(state.revoked_actors.is_empty());
        assert!(safe_mode_ids(&state).is_empty());
    }

    #[test]
    fn passwords_never_reach_the_log() {
        let mut state = AppState::new();
        visit(&mut state, "contractor_ion", "tok-ion");
        visit(&mut state, "bob", "hunter2");
        assert!(state
            .events
            .iter()
            .all(|e| !e.detail.contains("tok-ion") && !e.detail.contains("hunter2")));
    }

    #[test]
    fn two_changes_within_the_window_lock_the_fleet() {
        let mut state = AppState::new();
        visit(&mut state, "contractor_ion", "tok-ion");
        run(&mut state, SIGNAL_WINDOW_TICKS);
        visit(&mut state, "contractor_ion", "tok-ion");
        assert_eq!(safe_mode_ids(&state).len(), 20);
        assert!(state.events.iter().any(|e| e.reason == "multiple_signals"));
    }

    #[test]
    fn changes_far_apart_do_not_lock_the_fleet() {
        let mut state = AppState::new();
        visit(&mut state, "contractor_ion", "tok-ion");
        run(&mut state, SIGNAL_WINDOW_TICKS + 1);
        visit(&mut state, "contractor_ion", "tok-ion");
        assert_eq!(safe_mode_ids(&state).len(), 10);
    }

    #[test]
    fn a_change_and_an_inconsistent_reading_lock_the_fleet() {
        let mut state = AppState::new();
        defrost(&mut state, "contractor_ana", "tok-ana", 13);
        run(&mut state, 10);
        visit(&mut state, "contractor_ion", "tok-ion");
        state.spoof_sensor(13, -18.0);
        run(&mut state, 1);
        assert_eq!(safe_mode_ids(&state).len(), 20);
    }

    #[test]
    fn inconsistent_readings_alone_do_not_lock_the_fleet() {
        let mut state = AppState::new();
        for id in [11, 13] {
            defrost(&mut state, "contractor_ana", "tok-ana", id);
        }
        run(&mut state, 10);
        state.spoof_sensor(11, -18.0);
        state.spoof_sensor(13, -18.0);
        run(&mut state, 1);
        assert_eq!(safe_mode_ids(&state), [11, 13]);
    }

    #[test]
    fn honeypot_safe_mode_still_releases_budget_after_a_real_recovery() {
        let mut state = AppState::new();
        defrost(&mut state, "contractor_ion", "tok-ion", 4); // 75 of 100 kW
        visit(&mut state, "contractor_ion", "tok-ion");
        run(&mut state, 400);
        assert_eq!(state.budget.kw_at_risk, 0.0);
        assert_eq!(state.stores[3].status, Status::SafeMode);
    }

    #[test]
    fn unlock_reopens_the_stores_but_not_the_revoked_token() {
        let mut state = AppState::new();
        visit(&mut state, "contractor_ion", "tok-ion");
        state.unlock();
        assert!(safe_mode_ids(&state).is_empty());
        assert_eq!(
            defrost(&mut state, "contractor_ion", "tok-ion", 1).1,
            "token_revoked"
        );
        // Earlier signals are forgotten: one new change is not a pile-up.
        visit(&mut state, "contractor_ana", "tok-ana");
        assert_eq!(safe_mode_ids(&state), (11..=20).collect::<Vec<_>>());
    }

    #[test]
    fn stolen_owner_token_locks_the_fleet_but_the_owner_can_still_recover() {
        let mut state = AppState::new();
        visit(&mut state, "owner", "tok-owner");
        assert_eq!(safe_mode_ids(&state).len(), 20);
        assert!(!state.revoked_actors.contains("owner"));
    }

    #[test]
    fn with_the_defense_off_the_honeypot_only_records() {
        let mut state = AppState::new();
        state.defense_enabled = false;
        visit(&mut state, "contractor_ion", "tok-ion");
        visit(&mut state, "contractor_ion", "tok-ion");
        assert_eq!(count(&state, EventKind::HoneypotChange), 2);
        assert!(state.revoked_actors.is_empty());
        assert!(safe_mode_ids(&state).is_empty());
    }
}
