use std::collections::BTreeMap;

use sha2::{Digest, Sha256};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MeterReading {
    pub meter_id: String,
    pub observed_at_unix: u64,
    pub cumulative_wh: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEvent {
    pub reading: MeterReading,
    pub sequence: u64,
    pub previous_digest: [u8; 32],
    pub digest: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuditError {
    InvalidMeterId,
    SequenceOverflow,
    InvalidSequence { expected: u64, actual: u64 },
    TimestampRegressed,
    CounterRegressed,
    PreviousDigestMismatch,
    DigestMismatch,
}

impl std::fmt::Display for AuditError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{self:?}")
    }
}

impl std::error::Error for AuditError {}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AuditRegistry {
    events: Vec<AuditEvent>,
    meter_state: BTreeMap<String, MeterState>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct MeterState {
    sequence: u64,
    observed_at_unix: u64,
    cumulative_wh: u64,
}

impl AuditRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn append(&mut self, reading: MeterReading) -> Result<&AuditEvent, AuditError> {
        validate_meter_id(&reading.meter_id)?;

        let sequence = match self.meter_state.get(&reading.meter_id) {
            Some(previous) => {
                if reading.observed_at_unix < previous.observed_at_unix {
                    return Err(AuditError::TimestampRegressed);
                }
                if reading.cumulative_wh < previous.cumulative_wh {
                    return Err(AuditError::CounterRegressed);
                }
                previous
                    .sequence
                    .checked_add(1)
                    .ok_or(AuditError::SequenceOverflow)?
            }
            None => 1,
        };
        let previous_digest = self.events.last().map_or([0; 32], |event| event.digest);
        let digest = event_digest(&reading, sequence, &previous_digest);

        self.events.push(AuditEvent {
            reading: reading.clone(),
            sequence,
            previous_digest,
            digest,
        });
        self.meter_state.insert(
            reading.meter_id,
            MeterState {
                sequence,
                observed_at_unix: reading.observed_at_unix,
                cumulative_wh: reading.cumulative_wh,
            },
        );
        Ok(self.events.last().expect("event was just appended"))
    }

    pub fn events(&self) -> &[AuditEvent] {
        &self.events
    }

    pub fn verify(&self) -> Result<(), AuditError> {
        verify_events(&self.events)
    }

    pub fn from_events(events: Vec<AuditEvent>) -> Result<Self, AuditError> {
        verify_events(&events)?;
        let mut meter_state = BTreeMap::new();
        for event in &events {
            meter_state.insert(
                event.reading.meter_id.clone(),
                MeterState {
                    sequence: event.sequence,
                    observed_at_unix: event.reading.observed_at_unix,
                    cumulative_wh: event.reading.cumulative_wh,
                },
            );
        }
        Ok(Self {
            events,
            meter_state,
        })
    }
}

pub fn verify_events(events: &[AuditEvent]) -> Result<(), AuditError> {
    let mut meter_state: BTreeMap<&str, MeterState> = BTreeMap::new();
    let mut previous_digest = [0; 32];

    for event in events {
        validate_meter_id(&event.reading.meter_id)?;
        let expected_sequence = match meter_state.get(event.reading.meter_id.as_str()) {
            Some(previous) => {
                if event.reading.observed_at_unix < previous.observed_at_unix {
                    return Err(AuditError::TimestampRegressed);
                }
                if event.reading.cumulative_wh < previous.cumulative_wh {
                    return Err(AuditError::CounterRegressed);
                }
                previous
                    .sequence
                    .checked_add(1)
                    .ok_or(AuditError::SequenceOverflow)?
            }
            None => 1,
        };
        if event.sequence != expected_sequence {
            return Err(AuditError::InvalidSequence {
                expected: expected_sequence,
                actual: event.sequence,
            });
        }
        if event.previous_digest != previous_digest {
            return Err(AuditError::PreviousDigestMismatch);
        }
        if event.digest != event_digest(&event.reading, event.sequence, &previous_digest) {
            return Err(AuditError::DigestMismatch);
        }

        meter_state.insert(
            event.reading.meter_id.as_str(),
            MeterState {
                sequence: event.sequence,
                observed_at_unix: event.reading.observed_at_unix,
                cumulative_wh: event.reading.cumulative_wh,
            },
        );
        previous_digest = event.digest;
    }
    Ok(())
}

pub fn digest_hex(digest: &[u8; 32]) -> String {
    use std::fmt::Write as _;

    let mut output = String::with_capacity(64);
    for byte in digest {
        let _ = write!(output, "{byte:02x}");
    }
    output
}

fn validate_meter_id(meter_id: &str) -> Result<(), AuditError> {
    if meter_id.trim().is_empty()
        || meter_id.trim() != meter_id
        || meter_id.chars().any(char::is_control)
    {
        return Err(AuditError::InvalidMeterId);
    }
    Ok(())
}

fn event_digest(reading: &MeterReading, sequence: u64, previous_digest: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"eco-energy-audit-registry:event:v1\0");
    hasher.update(previous_digest);
    hasher.update((reading.meter_id.len() as u64).to_le_bytes());
    hasher.update(reading.meter_id.as_bytes());
    hasher.update(sequence.to_le_bytes());
    hasher.update(reading.observed_at_unix.to_le_bytes());
    hasher.update(reading.cumulative_wh.to_le_bytes());
    hasher.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::{AuditError, AuditRegistry, MeterReading, digest_hex, verify_events};

    fn reading(meter_id: &str, observed_at_unix: u64, cumulative_wh: u64) -> MeterReading {
        MeterReading {
            meter_id: meter_id.into(),
            observed_at_unix,
            cumulative_wh,
        }
    }

    #[test]
    fn chains_events_across_meters_and_restores_verified_history() {
        let mut registry = AuditRegistry::new();
        registry.append(reading("meter-a", 100, 120)).unwrap();
        registry.append(reading("meter-b", 101, 80)).unwrap();
        registry.append(reading("meter-a", 102, 240)).unwrap();

        let events = registry.events();
        assert_eq!(events[0].sequence, 1);
        assert_eq!(events[1].sequence, 1);
        assert_eq!(events[2].sequence, 2);
        assert_eq!(events[1].previous_digest, events[0].digest);
        assert_eq!(events[2].previous_digest, events[1].digest);
        registry.verify().unwrap();
        assert_eq!(
            AuditRegistry::from_events(events.to_vec())
                .unwrap()
                .events(),
            events
        );
    }

    #[test]
    fn rejects_regressing_readings_without_appending() {
        let mut registry = AuditRegistry::new();
        registry.append(reading("meter-a", 100, 120)).unwrap();

        assert_eq!(
            registry.append(reading("meter-a", 99, 130)),
            Err(AuditError::TimestampRegressed)
        );
        assert_eq!(
            registry.append(reading("meter-a", 101, 119)),
            Err(AuditError::CounterRegressed)
        );
        assert_eq!(registry.events().len(), 1);
    }

    #[test]
    fn rejects_blank_or_noncanonical_meter_ids() {
        let mut registry = AuditRegistry::new();
        assert_eq!(
            registry.append(reading("  meter-a", 100, 120)),
            Err(AuditError::InvalidMeterId)
        );
        assert_eq!(
            registry.append(reading(" \t ", 100, 120)),
            Err(AuditError::InvalidMeterId)
        );
        assert!(registry.events().is_empty());
    }

    #[test]
    fn detects_payload_changes_and_event_reordering() {
        let mut registry = AuditRegistry::new();
        registry.append(reading("meter-a", 100, 120)).unwrap();
        registry.append(reading("meter-b", 101, 80)).unwrap();
        let mut changed = registry.events().to_vec();
        changed[0].reading.cumulative_wh += 1;
        assert_eq!(verify_events(&changed), Err(AuditError::DigestMismatch));

        let mut reordered = registry.events().to_vec();
        reordered.swap(0, 1);
        assert!(verify_events(&reordered).is_err());

        let mut skipped_sequence = registry.events().to_vec();
        skipped_sequence[1].sequence += 1;
        assert_eq!(
            verify_events(&skipped_sequence),
            Err(AuditError::InvalidSequence {
                expected: 1,
                actual: 2,
            })
        );
    }

    #[test]
    fn identical_inputs_produce_identical_sha256_chains() {
        let mut first = AuditRegistry::new();
        let mut second = AuditRegistry::new();
        for registry in [&mut first, &mut second] {
            registry.append(reading("meter-a", 100, 120)).unwrap();
            registry.append(reading("meter-a", 101, 121)).unwrap();
        }
        assert_eq!(first.events(), second.events());
        assert_eq!(digest_hex(&first.events()[0].digest).len(), 64);
    }
}
