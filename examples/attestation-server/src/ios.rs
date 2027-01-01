//! In-memory App Attest key store and optional DeviceCheck client.

use std::collections::HashMap;
use std::sync::Mutex;

/// Server-side App Attest record: key id, public key, counter, receipt.
#[derive(Clone, Debug)]
pub struct StoredAppAttestKey {
    pub key_id: Vec<u8>,
    pub public_key: Vec<u8>,
    pub counter: u32,
    pub receipt: Vec<u8>,
}

/// Process-local key store. Production backends should persist this.
#[derive(Default)]
pub struct AppAttestStore {
    keys: Mutex<HashMap<String, StoredAppAttestKey>>,
}

impl AppAttestStore {
    pub fn insert(&self, record: StoredAppAttestKey) {
        let id = hex::encode(&record.key_id);
        self.keys
            .lock()
            .expect("app attest lock")
            .insert(id, record);
    }

    pub fn get(&self, key_id: &[u8]) -> Option<StoredAppAttestKey> {
        self.keys
            .lock()
            .expect("app attest lock")
            .get(&hex::encode(key_id))
            .cloned()
    }

    pub fn update_counter(&self, key_id: &[u8], counter: u32) -> bool {
        let mut store = self.keys.lock().expect("app attest lock");
        match store.get_mut(&hex::encode(key_id)) {
            Some(record) if counter > record.counter => {
                record.counter = counter;
                true
            }
            _ => false,
        }
    }
}

/// DeviceCheck fallback when App Attest is unavailable.
pub trait DeviceCheckClient: Send + Sync {
    fn validate_token(&self, device_token: &[u8]) -> Result<DeviceCheckVerdict, String>;
}

#[derive(Clone, Debug)]
pub struct DeviceCheckVerdict {
    pub bit0: Option<bool>,
    pub bit1: Option<bool>,
    pub last_update_time: Option<String>,
}

pub struct FakeDeviceCheckClient {
    pub response: Result<DeviceCheckVerdict, String>,
}

impl DeviceCheckClient for FakeDeviceCheckClient {
    fn validate_token(&self, _device_token: &[u8]) -> Result<DeviceCheckVerdict, String> {
        self.response.clone()
    }
}

/// Placeholder used when Apple DeviceCheck credentials are not configured.
pub struct UnconfiguredDeviceCheckClient;

impl DeviceCheckClient for UnconfiguredDeviceCheckClient {
    fn validate_token(&self, _device_token: &[u8]) -> Result<DeviceCheckVerdict, String> {
        Err("DeviceCheck is not configured; set APPLE_DEVICECHECK_KEY_ID, APPLE_DEVICECHECK_TEAM_ID and APPLE_DEVICECHECK_P8".into())
    }
}
