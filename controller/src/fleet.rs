//! The controllers' memory: one simulated store behind each Modbus unit ID.

use plant::registers::{self, holding, input};
use plant::{Plant, DEFAULT_OUTSIDE_TEMP_C, NOISE_C, STORE_COUNT};
use rand::Rng;
use tokio_modbus::ExceptionCode;

#[derive(Debug)]
struct Unit {
    id: u32,
    plant: Plant,
    outside_c: f64,
    spoof_active: bool,
    spoof_c: f64,
    sample: u16,
}

impl Unit {
    fn factory(id: u32) -> Self {
        Unit {
            id,
            plant: Plant::factory(id),
            outside_c: DEFAULT_OUTSIDE_TEMP_C,
            spoof_active: false,
            spoof_c: 0.0,
            sample: 0,
        }
    }

    fn holding(&self) -> [u16; holding::COUNT as usize] {
        let p = &self.plant;
        [
            registers::encode(p.setpoint_c),
            registers::encode_ticks(p.defrost_duration_ticks),
            u16::from(p.defrost),
            registers::encode_ticks(p.defrost_override_ticks.unwrap_or(0)),
            u16::from(self.spoof_active),
            registers::encode(self.spoof_c),
            registers::encode(self.outside_c),
            0,
        ]
    }

    fn input(&self) -> [u16; input::COUNT as usize] {
        let p = &self.plant;
        [
            registers::encode(p.sensor_temp_c),
            registers::encode(p.compressor_kw),
            self.sample,
            registers::encode(p.temp_c),
        ]
    }

    /// Writes consecutive holding registers, all or nothing.
    fn write(&mut self, start: u16, values: &[u16]) -> Result<(), ExceptionCode> {
        let end = usize::from(start) + values.len();
        if values.is_empty() || end > usize::from(holding::COUNT) {
            return Err(ExceptionCode::IllegalDataAddress);
        }
        let mut new = self.holding();
        new[usize::from(start)..end].copy_from_slice(values);
        let written = |register: u16| (usize::from(start)..end).contains(&usize::from(register));
        let at = |register: u16| new[usize::from(register)];

        for flag in [
            holding::DEFROST,
            holding::SIM_SPOOF_ACTIVE,
            holding::SIM_RESET,
        ] {
            if written(flag) && at(flag) > 1 {
                return Err(ExceptionCode::IllegalDataValue);
            }
        }
        if written(holding::SIM_RESET) && at(holding::SIM_RESET) == 1 {
            let sample = self.sample;
            *self = Unit::factory(self.id);
            self.sample = sample;
            return Ok(());
        }
        if written(holding::SETPOINT) {
            self.plant.setpoint_c = registers::decode(at(holding::SETPOINT));
        }
        if written(holding::DEFROST_DURATION) {
            self.plant.defrost_duration_ticks = u64::from(at(holding::DEFROST_DURATION));
        }
        if written(holding::DEFROST) {
            let once = u64::from(at(holding::DEFROST_ONCE));
            self.plant
                .set_defrost(at(holding::DEFROST) == 1, (once > 0).then_some(once));
        }
        if written(holding::SIM_OUTSIDE_TEMP) {
            self.outside_c = registers::decode(at(holding::SIM_OUTSIDE_TEMP));
        }
        if written(holding::SIM_SPOOF_ACTIVE) || written(holding::SIM_SPOOF_TEMP) {
            self.spoof_active = at(holding::SIM_SPOOF_ACTIVE) == 1;
            self.spoof_c = registers::decode(at(holding::SIM_SPOOF_TEMP));
            self.plant.spoof_c = self.spoof_active.then_some(self.spoof_c);
            self.plant.sensor_temp_c = self.plant.spoof_c.unwrap_or(self.plant.temp_c);
        }
        Ok(())
    }
}

#[derive(Debug)]
pub struct Fleet {
    units: Vec<Unit>,
}

impl Fleet {
    pub fn new() -> Self {
        Fleet {
            units: (1..=STORE_COUNT).map(Unit::factory).collect(),
        }
    }

    /// One tick for the whole fleet.
    pub fn tick(&mut self, rng: &mut impl Rng) {
        for unit in &mut self.units {
            // A little random wobble, so the readings aren't perfectly smooth.
            let noise = rng.random_range(-NOISE_C..=NOISE_C);
            // The physics of this one fridge (see the `plant` crate).
            unit.plant.step(unit.outside_c, noise);
            // A counter the gate reads, to tell a new reading from an old one.
            unit.sample = unit.sample.wrapping_add(1);
        }
    }

    fn unit(&mut self, unit_id: u8) -> Result<&mut Unit, ExceptionCode> {
        self.units
            .iter_mut()
            .find(|u| u.id == u32::from(unit_id))
            .ok_or(ExceptionCode::GatewayTargetDevice)
    }

    pub fn read_holding(
        &mut self,
        unit: u8,
        start: u16,
        count: u16,
    ) -> Result<Vec<u16>, ExceptionCode> {
        slice(&self.unit(unit)?.holding(), start, count)
    }

    pub fn read_input(
        &mut self,
        unit: u8,
        start: u16,
        count: u16,
    ) -> Result<Vec<u16>, ExceptionCode> {
        slice(&self.unit(unit)?.input(), start, count)
    }

    pub fn write_holding(
        &mut self,
        unit: u8,
        start: u16,
        values: &[u16],
    ) -> Result<(), ExceptionCode> {
        self.unit(unit)?.write(start, values)
    }
}

fn slice(registers: &[u16], start: u16, count: u16) -> Result<Vec<u16>, ExceptionCode> {
    let start = usize::from(start);
    registers
        .get(start..start + usize::from(count))
        .filter(|s| !s.is_empty())
        .map(<[u16]>::to_vec)
        .ok_or(ExceptionCode::IllegalDataAddress)
}

#[cfg(test)]
mod tests {
    use rand::{rngs::StdRng, SeedableRng};

    use super::*;

    #[test]
    fn a_written_defrost_runs_for_its_one_time_duration() {
        let mut fleet = Fleet::new();
        let mut rng = StdRng::seed_from_u64(1);
        fleet.write_holding(3, holding::DEFROST, &[1, 2]).unwrap();
        fleet.tick(&mut rng);
        assert_eq!(fleet.read_holding(3, holding::DEFROST, 1).unwrap(), [1]);
        assert_eq!(
            fleet.read_input(3, input::COMPRESSOR_POWER, 1).unwrap(),
            [0]
        );
        fleet.tick(&mut rng);
        assert_eq!(fleet.read_holding(3, holding::DEFROST, 1).unwrap(), [0]);
        // Other stores are separate units.
        assert_eq!(fleet.read_holding(4, holding::DEFROST, 1).unwrap(), [0]);
    }

    #[test]
    fn a_spoof_changes_the_sensor_but_not_the_truth() {
        let mut fleet = Fleet::new();
        let fake = registers::encode(-30.0);
        fleet
            .write_holding(1, holding::SIM_SPOOF_ACTIVE, &[1, fake])
            .unwrap();
        let read = fleet.read_input(1, 0, input::COUNT).unwrap();
        assert_eq!(registers::decode(read[0]), -30.0);
        assert_ne!(read[3], fake);
        fleet.write_holding(1, holding::SIM_RESET, &[1]).unwrap();
        let read = fleet.read_input(1, 0, input::COUNT).unwrap();
        assert_eq!(read[0], read[3]);
    }

    #[test]
    fn bad_requests_are_refused() {
        let mut fleet = Fleet::new();
        assert_eq!(
            fleet.read_input(21, 0, 1),
            Err(ExceptionCode::GatewayTargetDevice)
        );
        assert_eq!(
            fleet.read_input(1, 3, 2),
            Err(ExceptionCode::IllegalDataAddress)
        );
        assert_eq!(
            fleet.write_holding(1, 7, &[0, 0]),
            Err(ExceptionCode::IllegalDataAddress)
        );
        assert_eq!(
            fleet.write_holding(1, holding::DEFROST, &[2]),
            Err(ExceptionCode::IllegalDataValue)
        );
    }
}
