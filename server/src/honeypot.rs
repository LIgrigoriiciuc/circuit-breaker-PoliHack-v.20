//! A fake controller login that no honest user has a reason to visit, and the
//! graduated response to what happens there.
//!
//! 1. Login only: alert, nothing blocked.
//! 2. Login and a sensitive change: if the login used a real credential, revoke it.
//! 3. The AI trap tool is handled by the gate.

use std::collections::VecDeque;

use crate::gate;
use crate::state::{ActorType, AppState, EventKind};

pub const LOGIN_PAGE: &str = include_str!("honeypot_pages/login.html");
pub const PANEL_PAGE: &str = include_str!("honeypot_pages/panel.html");
pub const DONE_PAGE: &str = include_str!("honeypot_pages/done.html");

/// Old fake sessions are forgotten, so visitors can't fill the memory.
const MAX_SESSIONS: usize = 200;
/// Longest piece of visitor input copied into the log.
const MAX_INPUT_CHARS: usize = 40;

/// Whose real credential was typed into the fake login, if anyone's.
type Identity = Option<(&'static str, ActorType)>;

#[derive(Debug, Default)]
pub struct Honeypot {
    sessions: VecDeque<(String, Identity)>,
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

    // Without a real credential there is nobody to revoke.
    let Some((actor, actor_type)) = identity else {
        return;
    };
    if !state.defense_enabled {
        return;
    }

    // The owner's token is never revoked: the owner must stay in control.
    if actor != "owner" && !state.revoked_actors.contains(actor) {
        state.revoke_token(actor, actor_type, "honeypot_change");
    }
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
    use serde_json::json;

    use super::*;
    use crate::gate::{Command, Decision};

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

    fn count(state: &AppState, kind: EventKind) -> usize {
        state.events.iter().filter(|e| e.kind == kind).count()
    }

    #[test]
    fn login_alone_only_raises_an_alert() {
        let mut state = AppState::new();
        login(&mut state, "a".into(), "contractor_ion", "tok-ion");
        assert_eq!(count(&state, EventKind::HoneypotLogin), 1);
        assert!(state.revoked_actors.is_empty());
        assert_eq!(
            defrost(&mut state, "contractor_ion", "tok-ion", 1).0,
            Decision::Allow
        );
    }

    #[test]
    fn change_with_a_stolen_token_revokes_only_that_token() {
        let mut state = AppState::new();
        visit(&mut state, "contractor_ion", "tok-ion");

        assert_eq!(count(&state, EventKind::HoneypotChange), 1);
        assert_eq!(
            defrost(&mut state, "contractor_ion", "tok-ion", 1).1,
            "token_revoked"
        );
        assert_eq!(
            defrost(&mut state, "contractor_ana", "tok-ana", 13).0,
            Decision::Allow
        );
        assert_eq!(
            defrost(&mut state, "owner", "tok-owner", 1).0,
            Decision::Allow
        );
    }

    #[test]
    fn visitors_without_a_real_credential_cannot_revoke_anything() {
        let mut state = AppState::new();
        for _ in 0..5 {
            visit(&mut state, "contractor_ana", "guess");
        }
        change(&mut state, None, "defrost", "true");
        change(&mut state, Some("made-up"), "defrost", "true");
        assert_eq!(count(&state, EventKind::HoneypotChange), 7);
        assert!(state.revoked_actors.is_empty());
    }

    #[test]
    fn a_harmless_change_does_not_revoke() {
        let mut state = AppState::new();
        login(&mut state, "a".into(), "contractor_ion", "tok-ion");
        change(&mut state, Some("a"), "display_language", "ro");
        assert!(state.revoked_actors.is_empty());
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
    fn stolen_owner_token_is_never_revoked() {
        let mut state = AppState::new();
        visit(&mut state, "owner", "tok-owner");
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
    }
}
