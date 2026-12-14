//! Handles for the stateful sessions (TCP sessions, UDP pipes).

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

/// A table of `T` keyed by the opaque `u64` handles Go holds.
pub struct Registry<T> {
    next: AtomicU64,
    items: Mutex<HashMap<u64, Arc<Mutex<T>>>>,
}

impl<T> Registry<T> {
    pub fn new() -> Self {
        Self {
            next: AtomicU64::new(1),
            items: Mutex::new(HashMap::new()),
        }
    }

    fn table(&self) -> MutexGuard<'_, HashMap<u64, Arc<Mutex<T>>>> {
        self.items
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub fn insert(&self, item: T) -> u64 {
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        self.table().insert(id, Arc::new(Mutex::new(item)));
        id
    }

    pub fn remove(&self, id: u64) -> bool {
        self.table().remove(&id).is_some()
    }

    /// Runs `f` on the item behind `id`.
    pub fn with<R>(&self, id: u64, f: impl FnOnce(&mut T) -> R) -> Result<R, String> {
        let item = self
            .table()
            .get(&id)
            .cloned()
            .ok_or_else(|| format!("unknown handle {id}"))?;
        let mut guard = item
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Ok(f(&mut guard))
    }
}
