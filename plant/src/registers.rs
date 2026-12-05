//! Register map of the simulated controller (documented in CLAUDE.md).
//! One Modbus unit ID per store: unit 1 is store 1.

/// Holding registers (read and write).
pub mod holding {
    pub const SETPOINT: u16 = 0;
    /// The store's own defrost duration in ticks.
    pub const DEFROST_DURATION: u16 = 1;
    /// 1 while defrosting. Writing 1 starts a defrost afresh.
    pub const DEFROST: u16 = 2;
    /// Duration of the running defrost only; 0 means the store's own.
    /// Write it together with `DEFROST`, in one request.
    pub const DEFROST_ONCE: u16 = 3;
    // Registers from here on drive the simulation; real controllers have none.
    pub const SIM_SPOOF_ACTIVE: u16 = 4;
    pub const SIM_SPOOF_TEMP: u16 = 5;
    pub const SIM_OUTSIDE_TEMP: u16 = 6;
    /// Writing 1 puts the store back to its factory state.
    pub const SIM_RESET: u16 = 7;
    pub const COUNT: u16 = 8;
}

/// Input registers (read only).
pub mod input {
    /// The independent sensor.
    pub const TEMPERATURE: u16 = 0;
    pub const COMPRESSOR_POWER: u16 = 1;
    /// Counts physics ticks (wraps around), so a reader can tell new samples
    /// from ones it has already seen.
    pub const SAMPLE: u16 = 2;
    /// Simulation only: the real temperature, which a spoofed sensor hides.
    pub const SIM_TRUE_TEMPERATURE: u16 = 3;
    pub const COUNT: u16 = 4;
}

/// Temperatures and powers travel as signed hundredths.
const SCALE: f64 = 100.0;

pub fn encode(value: f64) -> u16 {
    let scaled = (value * SCALE)
        .round()
        .clamp(f64::from(i16::MIN), f64::from(i16::MAX));
    (scaled as i16) as u16
}

pub fn decode(register: u16) -> f64 {
    f64::from(register as i16) / SCALE
}

/// Tick counts, cut to what a register can hold.
pub fn encode_ticks(ticks: u64) -> u16 {
    u16::try_from(ticks).unwrap_or(u16::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hundredths_survive_the_round_trip() {
        for value in [-18.0, -15.01, -0.01, 0.0, 12.5, 60.0] {
            assert_eq!(decode(encode(value)), value);
        }
        assert_eq!(decode(encode(1e9)), 327.67);
        assert_eq!(encode_ticks(1 << 40), u16::MAX);
    }
}
