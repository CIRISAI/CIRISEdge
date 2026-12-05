//! The storage port for room state: namespaced keys to opaque PLAINTEXT values.
//! The engine-backed implementation seals them under the engine's one key root.

#[cfg(any(test, feature = "mesh-harness"))]
use std::collections::BTreeMap;
#[cfg(any(test, feature = "mesh-harness"))]
use std::sync::{Mutex, PoisonError};

use async_trait::async_trait;

/// A store fault. The text is for logs; callers branch on the variant of
/// `RoomStateError`, not on this.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("room state store: {0}")]
pub struct StoreFault(pub String);

/// The storage port for room MLS state: namespaced keys to opaque PLAINTEXT
/// values. The engine-backed implementation seals them under the engine's one
/// key root; nothing in this crate encrypts state at rest.
#[async_trait]
pub trait RoomStateStore: Send + Sync {
    /// The value at `(namespace, key)`, or `None`.
    async fn get(&self, namespace: &str, key: &[u8]) -> Result<Option<Vec<u8>>, StoreFault>;
    /// Write `value` at `(namespace, key)`, overwriting.
    async fn put(&self, namespace: &str, key: &[u8], value: &[u8]) -> Result<(), StoreFault>;
    /// Delete `(namespace, key)`; deleting an absent key is not an error.
    async fn delete(&self, namespace: &str, key: &[u8]) -> Result<(), StoreFault>;
    /// Every `(key, value)` in `namespace` whose key starts with `prefix`,
    /// ordered by key.
    async fn list(
        &self,
        namespace: &str,
        prefix: &[u8],
    ) -> Result<Vec<(Vec<u8>, Vec<u8>)>, StoreFault>;
}

#[cfg(any(test, feature = "mesh-harness"))]
type RowKey = (String, Vec<u8>);

#[cfg(any(test, feature = "mesh-harness"))]
/// An in-memory [`RoomStateStore`] holding PLAINTEXT. **For tests only**: it
/// seals nothing and survives nothing. It exists only in test builds and the
/// `mesh-harness` feature, so a release build cannot hold room keys in the clear. Production state goes through the
/// engine-backed store.
#[derive(Debug, Default)]
pub struct MemoryRoomStateStore {
    rows: Mutex<BTreeMap<RowKey, Vec<u8>>>,
    /// Tests: puts to a key that fail once, after so many more succeed (a
    /// write lost to a crash or a store fault at exactly that step).
    fail_after: Mutex<Vec<(Vec<u8>, usize)>>,
}

#[cfg(any(test, feature = "mesh-harness"))]
impl MemoryRoomStateStore {
    /// An empty store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The put to `key` (in any namespace) after `skip` more successful puts
    /// to it fails, once.
    pub fn fail_put_once_after(&self, key: &[u8], skip: usize) {
        self.fail_after
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((key.to_vec(), skip));
    }

    /// Clear every armed failure.
    pub fn disarm_puts(&self) {
        self.fail_after
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
    }
}

#[cfg(any(test, feature = "mesh-harness"))]
#[async_trait]
impl RoomStateStore for MemoryRoomStateStore {
    async fn get(&self, namespace: &str, key: &[u8]) -> Result<Option<Vec<u8>>, StoreFault> {
        Ok(self
            .rows
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&(namespace.to_owned(), key.to_vec()))
            .cloned())
    }

    async fn put(&self, namespace: &str, key: &[u8], value: &[u8]) -> Result<(), StoreFault> {
        {
            let mut armed = self
                .fail_after
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if let Some(i) = armed.iter().position(|(k, _)| k.as_slice() == key) {
                if armed[i].1 == 0 {
                    armed.remove(i);
                    return Err(StoreFault("injected put failure".into()));
                }
                armed[i].1 -= 1;
            }
        }
        self.rows
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert((namespace.to_owned(), key.to_vec()), value.to_vec());
        Ok(())
    }

    async fn delete(&self, namespace: &str, key: &[u8]) -> Result<(), StoreFault> {
        self.rows
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&(namespace.to_owned(), key.to_vec()));
        Ok(())
    }

    async fn list(
        &self,
        namespace: &str,
        prefix: &[u8],
    ) -> Result<Vec<(Vec<u8>, Vec<u8>)>, StoreFault> {
        Ok(self
            .rows
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .filter(|((ns, k), _)| ns == namespace && k.starts_with(prefix))
            .map(|((_, k), v)| (k.clone(), v.clone()))
            .collect())
    }
}
