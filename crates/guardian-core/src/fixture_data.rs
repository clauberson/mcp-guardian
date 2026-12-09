//! Synthetic data-boundary decision model. Not a DLP engine or runtime gate.
use crate::{valid_id, Mode};
use crate::mediation::MAX_FRAME;

const MAX_CANARIES: usize = 16;
const MAX_CANARY_BYTES: usize = 128;
const MAX_DESTINATIONS: usize = 32;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DataFinding {
    Clear,
    UnknownDestination,
    SyntheticCanary,
    InvalidInput,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DataAction { ObserveOnly, SimulateOnly, Block, ContinueEvaluation }

/// Exact matching only. No payload or canary value is returned or logged.
/// Destination labels and canaries are trusted fixture configuration, not
/// authenticated endpoints or a real secret inventory.
pub struct FixtureDataBoundary<'a> {
    destinations: &'a [&'a str],
    canaries: &'a [&'a [u8]],
}

impl<'a> FixtureDataBoundary<'a> {
    pub fn new(destinations: &'a [&'a str], canaries: &'a [&'a [u8]])
        -> Result<Self, DataFinding> {
        if destinations.is_empty() || destinations.len() > MAX_DESTINATIONS
            || destinations.iter().any(|d| !valid_id(d))
            || canaries.is_empty() || canaries.len() > MAX_CANARIES
            || canaries.iter().any(|c| c.is_empty() || c.len() > MAX_CANARY_BYTES)
        {
            return Err(DataFinding::InvalidInput);
        }
        Ok(Self { destinations, canaries })
    }

    pub fn inspect(&self, destination: &str, payload: &[u8]) -> DataFinding {
        if !valid_id(destination) || payload.len() > MAX_FRAME {
            return DataFinding::InvalidInput;
        }
        if self.canaries.iter().any(|c| payload.windows(c.len()).any(|w| w == *c)) {
            return DataFinding::SyntheticCanary;
        }
        if !self.destinations.contains(&destination) {
            return DataFinding::UnknownDestination;
        }
        DataFinding::Clear
    }
}

/// ContinueEvaluation is explicitly not permission. Other policy checks
/// remain mandatory. Structural errors block even in observe/simulate.
pub fn data_action(mode: Mode, finding: DataFinding) -> DataAction {
    if finding == DataFinding::InvalidInput || mode == Mode::Lockdown {
        return DataAction::Block;
    }
    match mode {
        Mode::Observe => DataAction::ObserveOnly,
        Mode::Simulate => DataAction::SimulateOnly,
        Mode::Enforce | Mode::Interactive if finding == DataFinding::Clear =>
            DataAction::ContinueEvaluation,
        _ => DataAction::Block,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const DEST: &[&str] = &["fixture-local"];
    const CANARY: &[&[u8]] = &[b"synthetic-canary"];

    #[test]
    fn exact_destination_and_canary_match() {
        let d = FixtureDataBoundary::new(DEST, CANARY).unwrap();
        assert_eq!(d.inspect("fixture-local", b"ordinary"), DataFinding::Clear);
        assert_eq!(d.inspect("fixture-local2", b"ordinary"), DataFinding::UnknownDestination);
        assert_eq!(d.inspect("fixture-local", b"prefix-synthetic-canary-suffix"), DataFinding::SyntheticCanary);
        assert_eq!(d.inspect("other", b"synthetic-canary"), DataFinding::SyntheticCanary);
    }

    #[test]
    fn active_modes_block_and_clear_does_not_grant_permission() {
        for mode in [Mode::Enforce, Mode::Interactive] {
            for finding in [DataFinding::UnknownDestination, DataFinding::SyntheticCanary, DataFinding::InvalidInput] {
                assert_eq!(data_action(mode, finding), DataAction::Block);
            }
            assert_eq!(data_action(mode, DataFinding::Clear), DataAction::ContinueEvaluation);
        }
    }

    #[test]
    fn observe_simulate_and_lockdown_remain_distinct() {
        assert_eq!(data_action(Mode::Observe, DataFinding::SyntheticCanary), DataAction::ObserveOnly);
        assert_eq!(data_action(Mode::Simulate, DataFinding::SyntheticCanary), DataAction::SimulateOnly);
        assert_eq!(data_action(Mode::Lockdown, DataFinding::Clear), DataAction::Block);
        assert_eq!(data_action(Mode::Observe, DataFinding::InvalidInput), DataAction::Block);
    }

    #[test]
    fn malformed_configuration_fails_closed() {
        assert!(FixtureDataBoundary::new(&[], CANARY).is_err());
        assert!(FixtureDataBoundary::new(DEST, &[]).is_err());
        assert!(FixtureDataBoundary::new(&["bad id"], CANARY).is_err());
        assert!(FixtureDataBoundary::new(DEST, &[b""]).is_err());
        let many = vec!["fixture"; MAX_DESTINATIONS + 1];
        assert!(FixtureDataBoundary::new(&many, CANARY).is_err());
        let many = vec![b"x".as_slice(); MAX_CANARIES + 1];
        assert!(FixtureDataBoundary::new(DEST, &many).is_err());
    }

    #[test]
    fn input_bounds_and_payload_free_result() {
        let d = FixtureDataBoundary::new(DEST, CANARY).unwrap();
        assert_eq!(d.inspect("bad id", b""), DataFinding::InvalidInput);
        assert_eq!(d.inspect("fixture-local", &vec![0; MAX_FRAME + 1]), DataFinding::InvalidInput);
        let finding = d.inspect("fixture-local", b"synthetic-canary");
        assert!(!format!("{finding:?}").contains("synthetic-canary"));
    }
}
