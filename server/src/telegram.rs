//! Optional forwarding of alerts to a Telegram chat. It is switched on only when
//! both environment variables are set, sends from its own thread and only logs
//! failures, so it can never slow down or stop the gate.

use std::sync::mpsc::{self, SyncSender};
use std::thread;
use std::time::Duration;

use serde_json::json;

const API: &str = "https://api.telegram.org";
const TIMEOUT: Duration = Duration::from_secs(10);
/// Alerts waiting to be sent; further ones are dropped.
const QUEUE: usize = 100;

pub struct Config {
    token: String,
    chat_id: String,
    api: String,
}

/// `None` unless `TELEGRAM_BOT_TOKEN` and `TELEGRAM_CHAT_ID` are both set.
pub fn config(variable: impl Fn(&str) -> Option<String>) -> Option<Config> {
    let read = |name| {
        let value = variable(name)?.trim().to_string();
        (!value.is_empty()).then_some(value)
    };
    Some(Config {
        token: read("TELEGRAM_BOT_TOKEN")?,
        chat_id: read("TELEGRAM_CHAT_ID")?,
        api: API.to_string(),
    })
}

/// Starts the sender thread and returns the queue that feeds it.
pub fn start(config: Config) -> SyncSender<String> {
    let (sender, receiver) = mpsc::sync_channel::<String>(QUEUE);
    thread::spawn(move || {
        for text in receiver {
            if let Err(error) = send(&config, &text) {
                eprintln!("Telegram: alert not sent: {error}");
            }
        }
    });
    sender
}

fn send(config: &Config, text: &str) -> Result<(), String> {
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .timeout_global(Some(TIMEOUT))
        .build()
        .into();
    agent
        .post(format!("{}/bot{}/sendMessage", config.api, config.token))
        .send_json(json!({
            "chat_id": config.chat_id,
            "text": format!("Circuit Breaker: {text}"),
        }))
        .map(|_| ())
        .map_err(|error| match error {
            ureq::Error::StatusCode(code) => format!("Telegram answered HTTP {code}"),
            // The URL holds the bot token, which must not reach the console.
            other => other.to_string().replace(&config.token, "<token>"),
        })
}

#[cfg(test)]
mod tests {
    use axum::extract::{Path, State};
    use axum::routing::post;
    use axum::{Json, Router};
    use serde_json::Value;
    use tokio::net::TcpListener;
    use tokio::sync::mpsc::{unbounded_channel, UnboundedReceiver, UnboundedSender};

    use super::*;

    #[test]
    fn without_both_variables_there_is_no_telegram() {
        assert!(config(|_| None).is_none());
        assert!(config(|name| (name == "TELEGRAM_BOT_TOKEN").then(|| "t".into())).is_none());
        assert!(config(|name| (name == "TELEGRAM_CHAT_ID").then(|| "1".into())).is_none());
        assert!(config(|_| Some("  ".into())).is_none());
        assert!(config(|_| Some("x".into())).is_some());
    }

    type Seen = UnboundedSender<(String, Value)>;

    /// A stand-in for Telegram on this machine: no test talks to the internet.
    async fn fake_telegram() -> (String, UnboundedReceiver<(String, Value)>) {
        let (sender, receiver) = unbounded_channel();
        let app =
            Router::new()
                .route(
                    "/{bot}/sendMessage",
                    post(
                        |State(seen): State<Seen>,
                         Path(bot): Path<String>,
                         Json(body): Json<Value>| async move {
                            let _ = seen.send((bot, body));
                        },
                    ),
                )
                .with_state(sender);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await });
        (address, receiver)
    }

    #[tokio::test]
    async fn a_queued_alert_reaches_the_chat() {
        let (api, mut seen) = fake_telegram().await;
        let queue = start(Config {
            token: "123:abc".into(),
            chat_id: "42".into(),
            api,
        });
        queue.try_send("possible attack".into()).unwrap();
        let (bot, body) = seen.recv().await.unwrap();
        assert_eq!(bot, "bot123:abc");
        assert_eq!(
            body,
            json!({ "chat_id": "42", "text": "Circuit Breaker: possible attack" })
        );
    }

    #[test]
    fn a_failure_is_reported_without_the_token() {
        let config = Config {
            token: "123:secret".into(),
            chat_id: "42".into(),
            // Nothing listens here.
            api: "http://127.0.0.1:1".into(),
        };
        let error = send(&config, "x").unwrap_err();
        assert!(!error.contains("secret"), "{error}");
    }
}
