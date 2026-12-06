//! The link to the fridges: the stores live in controllers reached over Modbus TCP.
//!
//! One task owns the connection. Every 500 ms it reads all stores into the
//! `AppState`, then runs the recovery checks and the daily count.
//! Changes the gate makes are queued and written to the registers at once.
//! A store that can't be read or written is "unavailable": nothing about it is
//! released and the gate refuses sensitive changes to it.

use std::net::SocketAddr;
use std::time::Duration;

use plant::registers::{self, holding, input};
use plant::{STORE_COUNT, TICK_MS};
use tokio::sync::mpsc::UnboundedReceiver;
use tokio::time::{timeout, MissedTickBehavior};
use tokio_modbus::client::{tcp, Context, Reader, Writer};
use tokio_modbus::slave::{Slave, SlaveContext};

use crate::state::{AppState, EventKind, Recovery, SharedState};
use crate::{coordinator, gate, normal};

/// How long the controllers get to answer one request.
const TIMEOUT: Duration = Duration::from_millis(300);
/// With more ticks than this between two samples, the old one says nothing.
const MAX_SAMPLE_GAP: u16 = 20;

/// Something to write into one store's controller.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Change {
    Setpoint(f64),
    DefrostDuration(u64),
    Defrost {
        on: bool,
        once: Option<u64>,
    },
    /// Simulated attacker on the sensor.
    Spoof(Option<f64>),
    /// Simulated weather.
    Outside(f64),
    /// Simulation reset.
    Reset,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Write {
    pub store_id: u32,
    pub change: Change,
}

impl Change {
    /// First holding register and the values to put there.
    fn registers(self) -> (u16, Vec<u16>) {
        match self {
            Change::Setpoint(c) => (holding::SETPOINT, vec![registers::encode(c)]),
            Change::DefrostDuration(t) => {
                (holding::DEFROST_DURATION, vec![registers::encode_ticks(t)])
            }
            // One request, so a defrost never starts with the wrong duration.
            Change::Defrost { on, once } => (
                holding::DEFROST,
                vec![u16::from(on), registers::encode_ticks(once.unwrap_or(0))],
            ),
            Change::Spoof(reading) => (
                holding::SIM_SPOOF_ACTIVE,
                vec![
                    u16::from(reading.is_some()),
                    registers::encode(reading.unwrap_or(0.0)),
                ],
            ),
            Change::Outside(c) => (holding::SIM_OUTSIDE_TEMP, vec![registers::encode(c)]),
            Change::Reset => (holding::SIM_RESET, vec![1]),
        }
    }
}

/// What one poll learned about one store.
#[derive(Debug, Clone, Copy)]
pub struct Reading {
    sensor_c: f64,
    compressor_kw: f64,
    sample: u16,
    true_c: f64,
    setpoint_c: f64,
    defrost_duration: u16,
    defrost: bool,
    defrost_once: u16,
}

enum Failure {
    /// This unit refused; the connection is fine.
    Unit(String),
    /// The connection is no use any more.
    Link(String),
}

struct Link {
    address: String,
    context: Option<Context>,
}

impl Link {
    fn new(address: String) -> Self {
        Link {
            address,
            context: None,
        }
    }

    async fn context(&mut self) -> Result<&mut Context, Failure> {
        if self.context.is_none() {
            let connect = async {
                let address: SocketAddr = tokio::net::lookup_host(&self.address)
                    .await?
                    .next()
                    .ok_or_else(|| std::io::Error::other("name has no address"))?;
                tcp::connect(address).await
            };
            let context = timeout(TIMEOUT, connect)
                .await
                .map_err(|_| Failure::Link("connecting timed out".to_string()))?
                .map_err(|e| Failure::Link(e.to_string()))?;
            self.context = Some(context);
        }
        Ok(self.context.as_mut().expect("connected just above"))
    }

    async fn read(&mut self, store_id: u32) -> Result<Reading, Failure> {
        let context = self.context().await?;
        context.set_slave(Slave(store_id as u8));
        let inputs = answer(timeout(TIMEOUT, context.read_input_registers(0, input::COUNT)).await)?;
        let count = holding::DEFROST_ONCE + 1;
        let held = answer(timeout(TIMEOUT, context.read_holding_registers(0, count)).await)?;
        if inputs.len() < usize::from(input::COUNT) || held.len() < usize::from(count) {
            return Err(Failure::Link("short answer".to_string()));
        }
        let i = |register: u16| inputs[usize::from(register)];
        let h = |register: u16| held[usize::from(register)];
        Ok(Reading {
            sensor_c: registers::decode(i(input::TEMPERATURE)),
            compressor_kw: registers::decode(i(input::COMPRESSOR_POWER)),
            sample: i(input::SAMPLE),
            true_c: registers::decode(i(input::SIM_TRUE_TEMPERATURE)),
            setpoint_c: registers::decode(h(holding::SETPOINT)),
            defrost_duration: h(holding::DEFROST_DURATION),
            defrost: h(holding::DEFROST) == 1,
            defrost_once: h(holding::DEFROST_ONCE),
        })
    }

    async fn write(&mut self, write: Write) -> Result<(), Failure> {
        let (start, values) = write.change.registers();
        let context = self.context().await?;
        context.set_slave(Slave(write.store_id as u8));
        answer(timeout(TIMEOUT, context.write_multiple_registers(start, &values)).await)
    }
}

/// Unpacks the layers of a Modbus reply: our timeout, the transport, the unit.
fn answer<T>(
    reply: Result<tokio_modbus::Result<T>, tokio::time::error::Elapsed>,
) -> Result<T, Failure> {
    match reply {
        Err(_) => Err(Failure::Link("no answer in time".to_string())),
        Ok(Err(error)) => Err(Failure::Link(error.to_string())),
        Ok(Ok(Err(exception))) => Err(Failure::Unit(exception.to_string())),
        Ok(Ok(Ok(value))) => Ok(value),
    }
}

type Readings = Vec<(u32, Result<Reading, String>)>;

/// Reads every store. After the connection fails, the rest aren't tried.
async fn poll(link: &mut Link) -> Readings {
    let mut readings = Vec::new();
    let mut broken: Option<String> = None;
    for store_id in 1..=STORE_COUNT {
        let result = match &broken {
            Some(why) => Err(why.clone()),
            None => match link.read(store_id).await {
                Ok(reading) => Ok(reading),
                Err(Failure::Unit(why)) => Err(why),
                Err(Failure::Link(why)) => {
                    link.context = None;
                    broken = Some(why.clone());
                    Err(why)
                }
            },
        };
        readings.push((store_id, result));
    }
    readings
}

/// Puts a poll's results into the state.
fn absorb(state: &mut AppState, readings: Readings) {
    let mut lost = Vec::new();
    let mut restored = Vec::new();
    let mut why_lost = String::new();

    for (store_id, result) in readings {
        let Some(store) = state.stores.iter_mut().find(|s| s.id == store_id) else {
            continue;
        };
        store.fresh_ticks = 0;
        // A change is still on its way: this reading may predate it.
        if store.pending_writes > 0 {
            continue;
        }
        let reading = match result {
            Ok(reading) => reading,
            Err(why) => {
                // Logged once: when it stops answering, or never did.
                if store.available || !store.reported_lost {
                    lost.push(store_id);
                    why_lost = why;
                }
                store.available = false;
                store.reported_lost = true;
                store.last_sample = None;
                continue;
            }
        };
        if !store.available {
            store.available = true;
            store.last_sample = None;
            restored.push(store_id);
        }
        store.reported_lost = false;
        let elapsed = match store.last_sample.replace(reading.sample) {
            Some(previous) if reading.sample.wrapping_sub(previous) <= MAX_SAMPLE_GAP => {
                reading.sample.wrapping_sub(previous)
            }
            // First sample, or a gap too long to compare across.
            _ => {
                store.recovery = Recovery::default();
                1
            }
        };
        store.fresh_ticks = u32::from(elapsed);
        store.temp_c = reading.true_c;
        store.sensor_temp_c = reading.sensor_c;
        store.compressor_kw = reading.compressor_kw;
        store.setpoint_c = reading.setpoint_c;
        store.defrost = reading.defrost;
        store.defrost_duration_ticks = u64::from(reading.defrost_duration);
        store.defrost_override_ticks =
            (reading.defrost_once > 0).then(|| u64::from(reading.defrost_once));
    }

    if !lost.is_empty() {
        let detail = format!(
            "{} unavailable: {why_lost}; nothing is released and sensitive changes are refused",
            gate::store_list(&lost)
        );
        log(
            state,
            EventKind::ControllerUnreachable,
            &lost,
            gate::UNREACHABLE,
            detail,
        );
    }
    if !restored.is_empty() {
        // The simulated weather and attacker are set from here.
        let outside = state.outside_temp_c;
        for &store_id in &restored {
            let spoof = state
                .stores
                .iter()
                .find(|s| s.id == store_id)
                .and_then(|s| s.spoof_c);
            state.send_field(store_id, Change::Outside(outside));
            state.send_field(store_id, Change::Spoof(spoof));
        }
        let detail = format!("{} reachable over Modbus", gate::store_list(&restored));
        log(
            state,
            EventKind::ControllerRestored,
            &restored,
            "controller_reached",
            detail,
        );
    }
}

fn log(state: &mut AppState, kind: EventKind, stores: &[u32], reason: &str, detail: String) {
    state.log_event(kind, "system", None, gate::single(stores), reason, detail);
}

/// Writes one queued change.
async fn deliver(state: &SharedState, link: &mut Link, write: Write) {
    let result = link.write(write).await;
    if matches!(result, Err(Failure::Link(_))) {
        link.context = None;
    }
    let mut state = state.lock().unwrap();
    let Some(store) = state.stores.iter_mut().find(|s| s.id == write.store_id) else {
        return;
    };
    store.pending_writes = store.pending_writes.saturating_sub(1);
    let Err(Failure::Unit(why) | Failure::Link(why)) = result else {
        return;
    };
    store.available = false;
    store.reported_lost = true;
    store.last_sample = None;
    let detail = format!(
        "{:?} for store {} was not written: {why}; capacity charged for it stays counted",
        write.change, write.store_id
    );
    log(
        &mut state,
        EventKind::ControllerUnreachable,
        &[write.store_id],
        "write_failed",
        detail,
    );
}

/// The server's main loop: serves the controllers forever.
pub async fn run(state: SharedState, address: String, mut writes: UnboundedReceiver<Write>) {
    // The Modbus connection to the controllers.
    let mut link = Link::new(address);
    let mut interval = tokio::time::interval(Duration::from_millis(TICK_MS));
    interval.set_missed_tick_behavior(MissedTickBehavior::Delay);
    loop {
        // Wait for whichever comes first: an allowed change, or the next round.
        tokio::select! {
            // Changes go out before the next read.
            biased;
            Some(write) = writes.recv() => deliver(&state, &mut link, write).await,
            // One round, every 500 ms.
            _ = interval.tick() => {
                // Ask all 20 controllers for their values.
                let readings = poll(&mut link).await;
                let mut state = state.lock().unwrap();
                // Copy them into the gate's memory.
                absorb(&mut state, readings);
                // Daily limit: add up the time stores spent too warm.
                coordinator::count_tick(&mut state);
                // Spot impossible readings; free the kW of recovered stores.
                coordinator::observe(&mut state);
                // Simulated honest contractors doing routine work.
                normal::tick(&mut state, &mut rand::rng());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use serde_json::json;
    use tokio::net::TcpListener;

    use super::*;
    use crate::state::Status;

    /// A gate connected to `address`, with normal operations off.
    fn gate_for(address: String) -> SharedState {
        let mut app = AppState::new();
        app.set_normal(false);
        let writes = app.connect_field();
        let state: SharedState = Arc::new(Mutex::new(app));
        tokio::spawn(run(state.clone(), address, writes));
        state
    }

    async fn until(state: &SharedState, what: &str, done: impl Fn(&AppState) -> bool) {
        for _ in 0..200 {
            if done(&state.lock().unwrap()) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("timed out waiting until {what}");
    }

    fn command(state: &SharedState, store: u32, field: &str, value: serde_json::Value) -> String {
        let command = serde_json::from_value(json!({
            "actor": "contractor_ion", "actor_type": "human", "token": "tok-ion",
            "store_id": store, "field": field, "value": value,
        }))
        .unwrap();
        gate::handle(&mut state.lock().unwrap(), &command).reason
    }

    #[tokio::test]
    async fn an_allowed_defrost_reaches_a_real_controller() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap().to_string();
        tokio::spawn(controller::run(listener));
        let state = gate_for(address);

        until(&state, "the controllers are reached", |s| {
            s.stores
                .iter()
                .all(|s| s.available && s.pending_writes == 0)
        })
        .await;
        assert_eq!(command(&state, 1, "defrost", json!(true)), "within_budget");
        // Warmth and a stopped compressor can only have come back over Modbus.
        until(&state, "store 1 warms", |s| {
            s.stores[0].temp_c > -15.0 && s.stores[0].compressor_kw == 0.0
        })
        .await;
        let state = state.lock().unwrap();
        assert_eq!(state.stores[0].status, Status::AtRisk);
        assert!(state.budget.daily_used > 0.0);
        assert!(!state
            .events
            .iter()
            .any(|e| e.kind == EventKind::InconsistentReading));
    }

    #[tokio::test]
    async fn without_controllers_sensitive_changes_are_refused() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap().to_string();
        drop(listener); // nobody listens there
        let state = gate_for(address);

        until(&state, "time passes", |s| s.tick >= 3).await;
        assert_eq!(
            command(&state, 1, "defrost", json!(true)),
            "controller_unreachable"
        );
        assert_eq!(
            command(&state, 1, "display_language", json!("ro")),
            "harmless_field"
        );
        state.lock().unwrap().set_defense(false);
        assert_eq!(
            command(&state, 1, "defrost", json!(true)),
            "controller_unreachable"
        );
        let state = state.lock().unwrap();
        assert!(state.stores.iter().all(|s| !s.available));
        assert_eq!(state.budget.kw_at_risk, 0.0);
    }

    fn reading(sample: u16, temp: f64) -> Reading {
        Reading {
            sensor_c: temp,
            compressor_kw: 2.5,
            sample,
            true_c: temp,
            setpoint_c: -25.0,
            defrost_duration: 40,
            defrost: false,
            defrost_once: 0,
        }
    }

    #[test]
    fn a_vanishing_controller_is_logged_once_and_holds_its_capacity() {
        let mut state = AppState::new();
        coordinator::mark_at_risk(&mut state, 0);
        for _ in 0..100 {
            absorb(&mut state, vec![(1, Err("connection refused".to_string()))]);
            coordinator::observe(&mut state);
        }
        assert!(!state.stores[0].available);
        assert!(state.budget.kw_at_risk > 0.0);
        let lost = state
            .events
            .iter()
            .filter(|e| e.kind == EventKind::ControllerUnreachable)
            .count();
        assert_eq!(lost, 1);
    }

    #[test]
    fn two_ticks_between_polls_are_not_mistaken_for_a_fake_reading() {
        let mut state = AppState::new();
        // Real cooling, read late: two ticks' worth at once.
        for (sample, temp) in [(1, -15.0), (3, -15.64), (3, -15.64), (5, -16.28)] {
            absorb(&mut state, vec![(1, Ok(reading(sample, temp)))]);
            coordinator::observe(&mut state);
        }
        assert_ne!(state.stores[0].status, Status::SafeMode);
        // The same fall within a single tick is still caught.
        absorb(&mut state, vec![(1, Ok(reading(6, -16.92)))]);
        coordinator::observe(&mut state);
        assert_eq!(state.stores[0].status, Status::SafeMode);
    }
}
