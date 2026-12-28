//! Trusted Network primitive (M3 / F02): catalog-scoped outbound calls backed by an in-memory
//! transport stand-in and gated by request-scoped information flow control.

use crate::flow::{Sink, Source};
use anyhow::{Result, bail};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;

/// Recorded outbound network call observed by the trusted backend.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NetworkCallRecord {
    pub tenant: String,
    pub catalog_name: String,
    pub sink: Sink,
    pub request: Vec<u8>,
    pub sources: BTreeSet<Source>,
}

/// Trusted network adapter. Only invoked after capability, flow, and budget checks pass.
pub trait NetworkBackend: Sync {
    fn call(&self, record: NetworkCallRecord) -> Result<Vec<u8>>;
}

/// In-memory stand-in transport for deterministic testing without external network I/O.
#[derive(Default)]
pub struct MemoryNetworkBackend {
    responses: Mutex<BTreeMap<String, Vec<u8>>>,
    calls: Mutex<Vec<NetworkCallRecord>>,
}

impl MemoryNetworkBackend {
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a canned response body for a catalog operation name.
    pub fn register_response(&self, catalog_name: &str, response: Vec<u8>) {
        self.responses
            .lock()
            .unwrap()
            .insert(catalog_name.to_owned(), response);
    }

    /// Snapshot of all calls that actually reached the backend.
    pub fn calls(&self) -> Vec<NetworkCallRecord> {
        self.calls.lock().unwrap().clone()
    }
}

impl NetworkBackend for MemoryNetworkBackend {
    fn call(&self, record: NetworkCallRecord) -> Result<Vec<u8>> {
        let name = record.catalog_name.clone();
        self.calls.lock().unwrap().push(record);
        match self.responses.lock().unwrap().get(&name) {
            Some(resp) => Ok(resp.clone()),
            None => bail!("no mock response registered for network operation"),
        }
    }
}
