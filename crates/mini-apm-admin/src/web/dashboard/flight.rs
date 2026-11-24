//! Bridge the bounded singleflight policy to cancellable Tokio waiters.

use std::collections::HashMap;
use std::future::Future;
use std::sync::{Mutex, MutexGuard};

use coalesce_machines::{Coalescer, FlightId, Joined, WaiterId};
use tokio::sync::oneshot;

#[cfg(test)]
mod tests;

pub(super) struct Flights<T>(Mutex<Active<T>>);

struct Active<T> {
    policy: Coalescer<32, 128>,
    waiting: HashMap<WaiterId, oneshot::Sender<T>>,
}

impl<T: Clone> Flights<T> {
    pub(super) fn new() -> Self {
        Self(Mutex::new(Active {
            policy: Coalescer::new(),
            waiting: HashMap::new(),
        }))
    }

    fn lock(&self) -> MutexGuard<'_, Active<T>> {
        self.0.lock().expect("dashboard flight lock poisoned")
    }

    /// Share overlapping work only. `None` means the registry refused admission.
    pub(super) async fn load(&self, key: u64, work: impl Future<Output = T>) -> Option<T> {
        loop {
            let (role, receive) = {
                let mut active = self.lock();
                let Ok(joined) = active.policy.join(key) else {
                    return None;
                };
                let registration = match joined {
                    Joined::Leader(id) => (Role::Leader(id), None),
                    Joined::Follower { waiter, .. } => {
                        let (send, receive) = oneshot::channel();
                        active.waiting.insert(waiter, send);
                        (Role::Follower(waiter), Some(receive))
                    }
                };
                drop(active);
                registration
            };
            let mut guard = Registration {
                flights: self,
                role: Some(role),
            };
            if let Some(receive) = receive {
                // A cancelled leader drops its senders. Rejoin without executing
                // duplicate work: only the next elected leader runs the future.
                if let Ok(value) = receive.await {
                    return Some(value);
                }
            } else {
                let value = work.await;
                guard.complete(&value);
                return Some(value);
            }
        }
    }
}

struct Registration<'a, T: Clone> {
    flights: &'a Flights<T>,
    role: Option<Role>,
}

enum Role {
    Leader(FlightId),
    Follower(WaiterId),
}

impl<T: Clone> Registration<'_, T> {
    fn complete(&mut self, value: &T) {
        let Some(Role::Leader(id)) = self.role.take() else {
            unreachable!("only a flight leader can complete it");
        };
        let mut active = self.flights.lock();
        active.policy.complete(id).expect("active leader");
        while let Some(note) = active.policy.poll() {
            if let Some(send) = active.waiting.remove(&note.waiter()) {
                // A receiver for a disconnected client need not see the result.
                drop(send.send(value.clone()));
            }
        }
    }
}

impl<T: Clone> Drop for Registration<'_, T> {
    fn drop(&mut self) {
        match self.role.take() {
            Some(Role::Leader(id)) => {
                let mut active = self.flights.lock();
                active.policy.abandon(id).expect("active leader");
                while let Some(note) = active.policy.poll() {
                    active.waiting.remove(&note.waiter());
                }
                drop(active);
            }
            Some(Role::Follower(id)) => {
                let mut active = self.flights.lock();
                // Settlement may already have removed this follower.
                if active.waiting.remove(&id).is_some() {
                    active.policy.cancel(id).expect("registered follower");
                }
            }
            None => {}
        }
    }
}
