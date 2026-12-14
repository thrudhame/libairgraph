//! Durable unsigned work. Positions and signed bytes belong to the author.
use crate::contract::WallTime;
use airgraph_wire::codec::{Value, WireError};
use airgraph_wire::schema::{b, tuple};
use std::collections::{BTreeSet, VecDeque};
use std::time::Duration;
use zeroize::Zeroizing;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum EmissionPolicy {
    #[default]
    Now,
    Quiet {
        window_secs: u64,
    },
    Batch {
        max_entries: usize,
        max_wait_secs: u64,
    },
}

impl EmissionPolicy {
    pub(crate) fn value(self) -> Value {
        Value::Array(match self {
            Self::Now => vec![Value::Uint(0)],
            Self::Quiet { window_secs } => vec![Value::Uint(1), Value::Uint(window_secs)],
            Self::Batch {
                max_entries,
                max_wait_secs,
            } => {
                vec![
                    Value::Uint(2),
                    Value::Uint(max_entries as u64),
                    Value::Uint(max_wait_secs),
                ]
            }
        })
    }

    pub(crate) fn parse(value: &Value) -> Result<Self, WireError> {
        match value.array()? {
            [Value::Uint(0)] => Ok(Self::Now),
            [Value::Uint(1), Value::Uint(window_secs)] if *window_secs > 0 => Ok(Self::Quiet {
                window_secs: *window_secs,
            }),
            [
                Value::Uint(2),
                Value::Uint(max_entries),
                Value::Uint(max_wait_secs),
            ] if *max_entries > 0 && *max_wait_secs > 0 => Ok(Self::Batch {
                max_entries: usize::try_from(*max_entries)
                    .map_err(|_| WireError::Schema("emission count"))?,
                max_wait_secs: *max_wait_secs,
            }),
            _ => Err(WireError::Schema("emission policy")),
        }
    }
}

#[derive(Debug)]
pub(crate) struct QueuedEmission {
    pub key: Option<u64>,
    pub wall: WallTime,
    pub payload: Zeroizing<Vec<u8>>,
}

#[derive(Debug, Default)]
pub(crate) struct EmissionQueue {
    pub policy: EmissionPolicy,
    pub items: VecDeque<QueuedEmission>,
    /// Prefix already selected for release, kept through refusal or restart.
    pub forced: usize,
    pub blocked_at: Option<u64>,
}

impl EmissionQueue {
    pub fn deadline(&self) -> Option<WallTime> {
        let (wall, secs) = match self.policy {
            EmissionPolicy::Now => return None,
            EmissionPolicy::Quiet { window_secs } => (self.items.back()?.wall, window_secs),
            EmissionPolicy::Batch { max_wait_secs, .. } => {
                (self.items.front()?.wall, max_wait_secs)
            }
        };
        Some(WallTime(wall.0.saturating_add(Duration::from_secs(secs))))
    }

    pub fn value(&self) -> Value {
        Value::Array(vec![
            self.policy.value(),
            Value::Uint(self.forced as u64),
            self.blocked_at.map_or(Value::Null, Value::Uint),
            Value::Array(
                self.items
                    .iter()
                    .map(|item| {
                        Value::Array(vec![
                            item.key.map_or(Value::Null, Value::Uint),
                            Value::Uint(item.wall.0.as_secs()),
                            Value::Uint(u64::from(item.wall.0.subsec_nanos())),
                            b(&item.payload),
                        ])
                    })
                    .collect(),
            ),
        ])
    }

    pub fn restore(value: &Value, committed_key: impl Fn(u64) -> bool) -> Result<Self, WireError> {
        let fields = tuple(value, 4)?;
        let policy = EmissionPolicy::parse(&fields[0])?;
        let forced = usize::try_from(fields[1].uint()?)
            .map_err(|_| WireError::Schema("emission release prefix"))?;
        let optional_uint = |value: &Value| match value {
            Value::Null => Ok(None),
            value => value.uint().map(Some),
        };
        let blocked_at = optional_uint(&fields[2])?;
        let mut items = VecDeque::new();
        let mut keys = BTreeSet::new();
        for row in fields[3].array()? {
            let row = tuple(row, 4)?;
            let key = optional_uint(&row[0])?;
            if key.is_some_and(|key| committed_key(key) || !keys.insert(key)) {
                return Err(WireError::Schema("duplicate emission key"));
            }
            let nanos = row[2].uint()?;
            if nanos >= 1_000_000_000 {
                return Err(WireError::Schema("emission timestamp"));
            }
            items.push_back(QueuedEmission {
                key,
                wall: WallTime(Duration::new(row[1].uint()?, nanos as u32)),
                payload: Zeroizing::new(row[3].bytes()?.to_vec()),
            });
        }
        if forced > items.len() || (blocked_at.is_some() && forced == 0) {
            return Err(WireError::Schema("emission release prefix"));
        }
        Ok(Self {
            policy,
            items,
            forced,
            blocked_at,
        })
    }
}
