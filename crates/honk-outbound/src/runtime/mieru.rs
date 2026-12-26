use std::sync::Arc;

use parking_lot::Mutex;

use super::{CapturedDialAdmission, NodeRuntime};

/// Generation-owned Mieru client slot.
///
/// The `honk_mieru::Client` (and its underlay multiplexer) is created lazily on
/// first traffic or warm-up so untouched nodes allocate zero sockets or tasks.
/// Speculative UDP preparations dial a detached client and publish it via
/// [`Self::publish_client`] only at winner commit.
pub struct MieruRuntime {
    init_lock: tokio::sync::Mutex<()>,
    state: Mutex<MieruRuntimeState>,
}

#[derive(Default)]
struct MieruRuntimeState {
    client: Option<Arc<honk_mieru::Client>>,
    dial_admission: Option<CapturedDialAdmission>,
    retained: bool,
    closed: bool,
}

impl std::fmt::Debug for MieruRuntime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let state = self.state.lock();
        f.debug_struct("MieruRuntime")
            .field("has_client", &state.client.is_some())
            .field("retained", &state.retained)
            .field("closed", &state.closed)
            .finish()
    }
}

impl MieruRuntime {
    pub(super) fn new() -> Self {
        Self {
            init_lock: tokio::sync::Mutex::new(()),
            state: Mutex::new(MieruRuntimeState::default()),
        }
    }

    /// Private unshared runtime used for speculative chain prefixes; never
    /// mutates or publishes into the live generation slot.
    pub(super) fn private(&self) -> Self {
        let dial_admission = self.state.lock().dial_admission.clone();
        Self {
            init_lock: tokio::sync::Mutex::new(()),
            state: Mutex::new(MieruRuntimeState {
                dial_admission,
                ..Default::default()
            }),
        }
    }

    pub(super) fn set_dial_admission(&self, admission: CapturedDialAdmission) {
        self.state.lock().dial_admission = Some(admission);
    }

    pub(crate) fn dial_admission(&self) -> Option<CapturedDialAdmission> {
        self.state.lock().dial_admission.clone()
    }

    pub(super) fn set_warm_retained(&self, retained: bool) {
        let mut state = self.state.lock();
        state.retained = retained;
    }

    /// Acquire or lazily start the generation-owned Mieru client.
    pub(crate) async fn client(
        &self,
        runtime: &Arc<NodeRuntime>,
    ) -> anyhow::Result<Arc<honk_mieru::Client>> {
        {
            let state = self.state.lock();
            anyhow::ensure!(!state.closed, "Mieru runtime is closed");
            if let Some(client) = state.client.as_ref().filter(|c| !c.is_closed()) {
                return Ok(Arc::clone(client));
            }
        }
        let _guard = self.init_lock.lock().await;
        {
            let state = self.state.lock();
            anyhow::ensure!(!state.closed, "Mieru runtime is closed");
            if let Some(client) = state.client.as_ref().filter(|c| !c.is_closed()) {
                return Ok(Arc::clone(client));
            }
        }
        let client = crate::proxy::mieru::build_client(runtime, self.dial_admission())?;
        let mut state = self.state.lock();
        if state.closed {
            client.close();
            anyhow::bail!("Mieru runtime is closed");
        }
        state.client = Some(Arc::clone(&client));
        Ok(client)
    }

    /// Publish a detached speculative client on winner commit.
    ///
    /// Returns `Ok(true)` if the slot adopted `client` (runtime owns its lifecycle),
    /// or `Ok(false)` if an incumbent live client already occupies the slot (caller
    /// must keep `client` alive only for the winning transport and close it on drop).
    pub(crate) fn publish_client(&self, client: Arc<honk_mieru::Client>) -> anyhow::Result<bool> {
        let mut state = self.state.lock();
        if state.closed {
            client.close();
            anyhow::bail!("Mieru runtime is closed");
        }
        if state.client.as_ref().is_some_and(|c| !c.is_closed()) {
            return Ok(false);
        }
        state.client = Some(client);
        Ok(true)
    }

    pub(super) fn live_underlay_count(&self) -> usize {
        self.state
            .lock()
            .client
            .as_ref()
            .map_or(0, |c| c.live_underlay_count())
    }

    pub(super) fn is_warm(&self) -> bool {
        self.state
            .lock()
            .client
            .as_ref()
            .is_some_and(|c| c.has_usable_underlay())
    }

    pub(super) fn reap_unretained_idle(&self) -> usize {
        let client = {
            let state = self.state.lock();
            if state.retained {
                return 0;
            }
            state.client.clone()
        };
        client.map_or(0, |c| c.reap_idle())
    }

    /// Non-terminal generation drain: stop accepting new sessions and close
    /// idle underlays while letting active streams finish naturally.
    pub(super) fn retire(&self) {
        let client = {
            let mut state = self.state.lock();
            state.closed = true;
            state.retained = false;
            state.client.take()
        };
        if let Some(client) = client {
            client.retire();
        }
    }

    /// Terminal teardown: force-close all underlays and active sessions.
    pub(super) fn shutdown(&self) {
        let client = {
            let mut state = self.state.lock();
            state.closed = true;
            state.retained = false;
            state.client.take()
        };
        if let Some(client) = client {
            client.close();
        }
    }
}
