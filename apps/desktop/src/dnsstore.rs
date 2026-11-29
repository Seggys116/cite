use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};

use crate::config::DNS_KEYCHAIN_SERVICE;
use crate::keychain::{OsKeyring, SecretBackend};

const MAX_CREDENTIAL_BYTES: usize = 512;

// credentials by provider id; only the keychain holds them, the config file keeps no secret
pub trait DnsCredentialStore: Send + Sync {
    fn get(&self, id: &str) -> Result<Option<String>, String>;
    fn set(&self, id: &str, credential: &str) -> Result<(), String>;
    fn delete(&self, id: &str) -> Result<(), String>;
}

fn check(id: &str, credential: Option<&str>) -> Result<(), String> {
    let id_ok = !id.is_empty()
        && id.len() <= 40
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    if !id_ok {
        return Err("provider id is not valid".into());
    }
    if let Some(c) = credential
        && (c.is_empty()
            || c.len() > MAX_CREDENTIAL_BYTES
            || !c.bytes().all(|b| b.is_ascii_graphic()))
    {
        return Err("credential is empty or contains invalid characters".into());
    }
    Ok(())
}

pub struct KeychainDnsStore<B: SecretBackend = OsKeyring> {
    backend: B,
}

impl KeychainDnsStore<OsKeyring> {
    pub fn system() -> Self {
        Self { backend: OsKeyring }
    }
}

#[cfg(test)]
impl<B: SecretBackend> KeychainDnsStore<B> {
    pub fn with_backend(backend: B) -> Self {
        Self { backend }
    }
}

impl<B: SecretBackend> DnsCredentialStore for KeychainDnsStore<B> {
    fn get(&self, id: &str) -> Result<Option<String>, String> {
        check(id, None)?;
        self.backend.read(DNS_KEYCHAIN_SERVICE, id)
    }

    fn set(&self, id: &str, credential: &str) -> Result<(), String> {
        check(id, Some(credential))?;
        self.backend.write(DNS_KEYCHAIN_SERVICE, id, credential)
    }

    fn delete(&self, id: &str) -> Result<(), String> {
        check(id, None)?;
        self.backend.remove(DNS_KEYCHAIN_SERVICE, id)
    }
}

// demo runs and tests keep credentials in memory so nothing reaches the real keychain
#[derive(Default)]
pub struct MemoryDnsStore {
    items: Mutex<HashMap<String, String>>,
}

impl DnsCredentialStore for MemoryDnsStore {
    fn get(&self, id: &str) -> Result<Option<String>, String> {
        check(id, None)?;
        let items = self.items.lock().unwrap_or_else(PoisonError::into_inner);
        Ok(items.get(id).cloned())
    }

    fn set(&self, id: &str, credential: &str) -> Result<(), String> {
        check(id, Some(credential))?;
        let mut items = self.items.lock().unwrap_or_else(PoisonError::into_inner);
        items.insert(id.into(), credential.into());
        Ok(())
    }

    fn delete(&self, id: &str) -> Result<(), String> {
        check(id, None)?;
        let mut items = self.items.lock().unwrap_or_else(PoisonError::into_inner);
        items.remove(id);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keychain::MemoryBackend;

    #[test]
    fn credentials_round_trip_under_the_dns_service() {
        let backend = MemoryBackend::default();
        let store = KeychainDnsStore::with_backend(backend);
        assert_eq!(store.get("cf-1").expect("get"), None);
        store.set("cf-1", "tok_abc").expect("set");
        store.set("cf-1", "tok_def").expect("overwrite");
        assert_eq!(store.get("cf-1").expect("get").as_deref(), Some("tok_def"));
        store.delete("cf-1").expect("delete");
        store.delete("cf-1").expect("delete twice");
        assert_eq!(store.get("cf-1").expect("get"), None);
    }

    #[test]
    fn dns_credentials_never_share_an_entry_with_node_tokens() {
        let backend = MemoryBackend::default();
        backend
            .write(crate::config::KEYCHAIN_SERVICE, "cf-1", "node_token")
            .expect("write");
        let store = KeychainDnsStore::with_backend(backend);
        assert_eq!(store.get("cf-1").expect("get"), None);
        assert_ne!(DNS_KEYCHAIN_SERVICE, crate::config::KEYCHAIN_SERVICE);
    }

    #[test]
    fn bad_ids_and_credentials_are_refused() {
        let store = MemoryDnsStore::default();
        for id in ["", "Upper", "has space", "a/b", &"x".repeat(41)] {
            assert!(store.set(id, "tok").is_err(), "{id:?}");
            assert!(store.get(id).is_err(), "{id:?}");
        }
        for bad in ["", "has space", "line\nbreak", "caf\u{e9}"] {
            assert!(store.set("cf-1", bad).is_err(), "{bad:?}");
        }
        assert!(store.set("cf-1", &"x".repeat(513)).is_err());
        store.set("cf-1", "pk1_a:sk1_b").expect("pair");
        assert_eq!(
            store.get("cf-1").expect("get").as_deref(),
            Some("pk1_a:sk1_b")
        );
    }

    #[test]
    #[ignore = "uses the real OS keychain"]
    fn system_store_keeps_dns_credentials_in_the_os_keychain() {
        let id = format!("cite-test-{}", std::process::id());
        let store = KeychainDnsStore::system();
        assert!(store.set(&id, "has space").is_err());
        store.set(&id, "pk1_key:sk1_secret").expect("set");
        assert_eq!(
            store.get(&id).expect("get").as_deref(),
            Some("pk1_key:sk1_secret")
        );
        #[cfg(target_os = "macos")]
        {
            let found = |id: &str| {
                std::process::Command::new("security")
                    .args([
                        "find-generic-password",
                        "-s",
                        DNS_KEYCHAIN_SERVICE,
                        "-a",
                        id,
                    ])
                    .output()
                    .expect("security tool")
                    .status
                    .success()
            };
            assert!(found(&id), "the item is not in the macOS keychain");
            store.delete(&id).expect("delete");
            assert!(!found(&id), "the item survived delete");
        }
        store.delete(&id).expect("delete is idempotent");
        assert_eq!(store.get(&id).expect("get"), None);
    }
}
