//! The simulated refrigeration plant: the physics of one store, and the Modbus
//! register map of its controller. The `controller` binary runs it; the server
//! only uses the register map and factory values (and the physics in tests).

pub mod registers;

pub const STORE_COUNT: u32 = 20;
/// Cooling capacities, repeated across the fleet.
const CAPACITIES_KW: [f64; 4] = [5.0, 10.0, 25.0, 50.0];
pub const DEFAULT_SETPOINT_C: f64 = -18.0;
/// How long a defrost runs before the controller ends it, unless changed remotely.
pub const DEFAULT_DEFROST_TICKS: u64 = 40;
pub const DEFAULT_OUTSIDE_TEMP_C: f64 = 30.0;
/// One physics step.
pub const TICK_MS: u64 = 500;
/// Size of the random temperature noise per tick.
pub const NOISE_C: f64 = 0.02;

/// Warming per tick while defrosting, at 20 °C outside or cooler.
const DEFROST_RISE_C: f64 = 0.5;
/// Extra defrost warming for each degree outside above 20 °C (+30% at 30 °C).
const HEAT_FACTOR_PER_C: f64 = 0.03;
const COOLING_C: f64 = 0.3;
const DRIFT_C: f64 = 0.05;
/// Compressor power draw as a share of cooling capacity.
pub const COMPRESSOR_SHARE: f64 = 0.25;

/// The equipment of one store.
#[derive(Debug, Clone, PartialEq)]
pub struct Plant {
    /// Cooling capacity.
    pub kw: f64,
    pub temp_c: f64,
    pub setpoint_c: f64,
    /// What the independent sensor reports.
    pub sensor_temp_c: f64,
    /// Simulated attacker spoof: the sensor reports this instead of `temp_c`.
    pub spoof_c: Option<f64>,
    pub compressor_kw: f64,
    pub defrost: bool,
    pub defrost_duration_ticks: u64,
    /// Duration asked for by the command that started the current defrost, if any.
    pub defrost_override_ticks: Option<u64>,
    /// Ticks spent in the current defrost.
    pub defrost_elapsed_ticks: u64,
}

impl Plant {
    /// A healthy store as it leaves the factory.
    pub fn factory(id: u32) -> Self {
        // Spread the starting temperatures so the stores don't cycle in lockstep.
        let temp_c = DEFAULT_SETPOINT_C - 0.5 + f64::from(id % 5) * 0.2;
        Plant {
            kw: capacity_kw(id),
            temp_c,
            setpoint_c: DEFAULT_SETPOINT_C,
            sensor_temp_c: temp_c,
            spoof_c: None,
            compressor_kw: 0.0,
            defrost: false,
            defrost_duration_ticks: DEFAULT_DEFROST_TICKS,
            defrost_override_ticks: None,
            defrost_elapsed_ticks: 0,
        }
    }

    /// Starts or stops a defrost. `once` sets how long this one lasts.
    pub fn set_defrost(&mut self, on: bool, once: Option<u64>) {
        self.defrost = on;
        self.defrost_elapsed_ticks = 0;
        self.defrost_override_ticks = once.filter(|_| on);
    }

    /// Advances the equipment by one tick: one fridge, half a second.
    pub fn step(&mut self, outside_c: f64, noise_c: f64) {
        // How much the temperature changes, and whether the compressor runs.
        let change = if self.defrost {
            // Defrosting: compressor off, warms up (faster when hot outside).
            self.compressor_kw = 0.0;
            DEFROST_RISE_C * (1.0 + (outside_c - 20.0).max(0.0) * HEAT_FACTOR_PER_C)
        } else if self.temp_c > self.setpoint_c {
            // Warmer than its setting: compressor on, cools down.
            self.compressor_kw = self.kw * COMPRESSOR_SHARE;
            -COOLING_C
        } else {
            // Cold enough: compressor off, drifts up slowly.
            self.compressor_kw = 0.0;
            DRIFT_C
        };

        let mut temp = self.temp_c + change + noise_c;
        // A defrosting store can't get warmer than the air around it.
        if self.defrost {
            temp = temp.min(outside_c.max(self.temp_c));
        }
        self.temp_c = temp;
        // The sensor normally tells the truth. A simulated attacker's fake value
        // (`spoof_c`) replaces what it reports, not the real temperature.
        self.sensor_temp_c = self.spoof_c.unwrap_or(temp);

        // The controller ends a defrost by itself once its duration is up.
        if self.defrost {
            self.defrost_elapsed_ticks += 1;
            let duration = self
                .defrost_override_ticks
                .unwrap_or(self.defrost_duration_ticks);
            if self.defrost_elapsed_ticks >= duration {
                self.set_defrost(false, None);
            }
        }
    }
}

/// Five stores each of 5, 10, 25 and 50 kW, repeating from store 1.
pub fn capacity_kw(id: u32) -> f64 {
    CAPACITIES_KW[(id as usize - 1) % CAPACITIES_KW.len()]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_fleet_has_450_kw() {
        assert_eq!((1..=STORE_COUNT).map(capacity_kw).sum::<f64>(), 450.0);
    }
}
