//! Which hours and connections of a status reply the caller already holds.
//!
//! A status poll answers every two seconds with up to 2000 connection rows that mostly did not change.
//! Building a JS object for each is the cost, so the caller names the list state it adopted (`baseline`) and
//! native leaves out each list that is *equal* to that one. Nothing here is a digest: a list is left out only
//! when it compares equal to the very snapshot that was handed out under that id.
//!
//! One slot, one `Arc<Snapshot>` (shared with the core's own cached snapshot, so no list is copied to keep it),
//! replaced by the next reply that changes anything. The lock is held only to read or replace the slot; lists
//! are compared outside it. A mismatch of any kind is answered in full, never with a guess.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use dingo_core::operator::ServerMeta;
use dingo_core::types::{ControlErrorKind, Snapshot};

/// What the lists were issued for. A baseline of another account, service, key or sign-in is not one.
#[derive(Debug, PartialEq, Eq)]
struct Scope {
    account: Option<String>,
    server_url: String,
    server_key: String,
    session_epoch: u64,
}

impl Scope {
    fn of(snapshot: &Snapshot, server: &ServerMeta) -> Self {
        Self {
            account: snapshot.account.clone(),
            server_url: server.server_url.clone(),
            server_key: server.server_key.clone(),
            session_epoch: snapshot.session_epoch,
        }
    }

    fn is(&self, snapshot: &Snapshot, server: &ServerMeta) -> bool {
        self.session_epoch == snapshot.session_epoch
            && self.account == snapshot.account
            && self.server_url == server.server_url
            && self.server_key == server.server_key
    }
}

struct Slot {
    id: u64,
    scope: Arc<Scope>,
    snapshot: Arc<Snapshot>,
}

/// What to put in a reply's lists.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Plan {
    /// Send `hours` / `flows`. False: left out, equal to the baseline's.
    pub hours: bool,
    pub flows: bool,
    /// The id of the list state this reply stands for, to be named as `baseline` next. None: no state to name.
    pub baseline: Option<u64>,
    /// The id the left out lists are equal to. Some exactly when a list is left out.
    pub reuse: Option<u64>,
}

impl Plan {
    /// Both lists, no id: what every reply that does not take part gets.
    pub const FULL: Plan = Plan {
        hours: true,
        flows: true,
        baseline: None,
        reuse: None,
    };
}

pub struct Baselines {
    slot: Mutex<Option<Slot>>,
    next: AtomicU64,
}

impl Default for Baselines {
    fn default() -> Self {
        Self::new()
    }
}

impl Baselines {
    pub const fn new() -> Self {
        Self {
            slot: Mutex::new(None),
            next: AtomicU64::new(1),
        }
    }

    /// Seed the monotonic baseline counter into a fresh disjoint per-process namespace
    /// (strictly positive and well below JS `Number.MAX_SAFE_INTEGER`, `2^53 - 1`) so that
    /// after an Android `:vpn` process restart, newly issued baseline ids can never collide
    /// with ids still held by the surviving UI process.
    pub fn seed_process_namespace(&self, seed: u64) {
        let bucket = (seed & 0x7FFF_FFFF).max(1);
        let start = (bucket << 20) | 1;
        let _ = self
            .next
            .compare_exchange(1, start, Ordering::SeqCst, Ordering::Relaxed);
    }

    /// Ids are never reused, so an id that left the slot never names something else later.
    fn issue(&self) -> u64 {
        self.next.fetch_add(1, Ordering::Relaxed)
    }

    fn slot(&self) -> MutexGuard<'_, Option<Slot>> {
        // Only whole assignments happen under the lock: a poisoned one still holds a coherent slot.
        self.slot.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Decides the lists of a status reply. `requested`: the baseline the caller says it holds.
    pub fn plan(
        &self,
        requested: Option<u64>,
        snapshot: &Arc<Snapshot>,
        server: &ServerMeta,
    ) -> Plan {
        // Without a session epoch nothing orders or scopes the lists, and a stale reply is not the state at all.
        if snapshot.session_epoch == 0
            || snapshot.error_kind == Some(ControlErrorKind::StaleSession)
        {
            return Plan::FULL;
        }
        let base = requested.and_then(|id| self.find(id, snapshot, server));
        let Some((id, held)) = base else {
            return self.install(snapshot, server, Plan::FULL);
        };
        let hours = !(Arc::ptr_eq(&held, snapshot) || held.hours == snapshot.hours);
        let flows = !(Arc::ptr_eq(&held, snapshot) || held.flows == snapshot.flows);
        if !hours && !flows {
            // Nothing to tell: the caller's baseline stays the baseline, and the slot stays as it is.
            return Plan {
                hours,
                flows,
                baseline: Some(id),
                reuse: Some(id),
            };
        }
        let plan = Plan {
            hours,
            flows,
            baseline: None,
            reuse: (!hours || !flows).then_some(id),
        };
        self.install(snapshot, server, plan)
    }

    /// The snapshot handed out under `id`, when it is the one in the slot and of this reply's scope.
    fn find(
        &self,
        id: u64,
        snapshot: &Snapshot,
        server: &ServerMeta,
    ) -> Option<(u64, Arc<Snapshot>)> {
        let (scope, held) = {
            let slot = self.slot();
            let slot = slot.as_ref().filter(|slot| slot.id == id)?;
            (Arc::clone(&slot.scope), Arc::clone(&slot.snapshot))
        };
        scope.is(snapshot, server).then_some((id, held))
    }

    fn install(&self, snapshot: &Arc<Snapshot>, server: &ServerMeta, plan: Plan) -> Plan {
        let id = self.issue();
        let slot = Slot {
            id,
            scope: Arc::new(Scope::of(snapshot, server)),
            snapshot: Arc::clone(snapshot),
        };
        // The previous slot is dropped after the lock is released.
        let _previous = self.slot().replace(slot);
        Plan {
            baseline: Some(id),
            ..plan
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use dingo_core::types::{FlowRow, Hour};

    fn server(url: &str) -> ServerMeta {
        ServerMeta {
            server_url: url.to_owned(),
            server_key: "key".to_owned(),
            has_default_server: true,
            is_custom_server: false,
        }
    }

    fn snapshot(epoch: u64, flows: usize) -> Arc<Snapshot> {
        let mut s = Snapshot::disconnected(true);
        s.session_epoch = epoch;
        s.account = Some("me@example.test".to_owned());
        s.hours = vec![Hour {
            at: 3_600_000,
            uploaded: 1,
            downloaded: 2,
        }];
        s.flows = (0..flows)
            .map(|i| FlowRow {
                id: format!("flow-{i}"),
                domain: "example.test".to_owned(),
                ..FlowRow::default()
            })
            .collect();
        Arc::new(s)
    }

    fn fresh(of: &Snapshot) -> Arc<Snapshot> {
        Arc::new(of.clone())
    }

    #[test]
    fn the_first_reply_is_full_and_names_a_baseline_the_next_one_can_use() {
        let b = Baselines::new();
        let a = snapshot(3, 4);
        let first = b.plan(None, &a, &server("https://a.test"));
        assert!(first.hours && first.flows && first.reuse.is_none());
        let id = first.baseline.expect("a baseline is named");
        // A different allocation with equal lists: equal is what counts, not identity.
        let second = b.plan(Some(id), &fresh(&a), &server("https://a.test"));
        assert_eq!((second.hours, second.flows), (false, false));
        assert_eq!((second.baseline, second.reuse), (Some(id), Some(id)));
    }

    #[test]
    fn each_list_is_left_out_only_when_it_is_equal() {
        let b = Baselines::new();
        let a = snapshot(3, 4);
        let id = b.plan(None, &a, &server("u")).baseline.unwrap();

        let mut grown = (*a).clone();
        grown.flows.push(FlowRow {
            id: "new".to_owned(),
            ..FlowRow::default()
        });
        let plan = b.plan(Some(id), &Arc::new(grown.clone()), &server("u"));
        assert_eq!(
            (plan.hours, plan.flows, plan.reuse),
            (false, true, Some(id))
        );
        let next = plan.baseline.expect("changed lists get a new baseline");
        assert_ne!(next, id);

        // The slot moved on: the old id no longer names anything.
        let old = b.plan(Some(id), &Arc::new(grown.clone()), &server("u"));
        assert!(old.hours && old.flows && old.reuse.is_none());

        let mut hour = grown.clone();
        hour.hours[0].downloaded += 1;
        let id = b
            .plan(None, &Arc::new(grown.clone()), &server("u"))
            .baseline
            .unwrap();
        let plan = b.plan(Some(id), &Arc::new(hour), &server("u"));
        assert_eq!(
            (plan.hours, plan.flows, plan.reuse.is_some()),
            (true, false, true)
        );
    }

    #[test]
    fn an_empty_list_is_a_list_and_not_an_omission() {
        let b = Baselines::new();
        let a = snapshot(3, 4);
        let id = b.plan(None, &a, &server("u")).baseline.unwrap();
        let mut empty = (*a).clone();
        empty.flows.clear();
        let plan = b.plan(Some(id), &Arc::new(empty), &server("u"));
        // The flows really are empty now: they are sent (as an empty list), not left out.
        assert!(plan.flows && !plan.hours);
    }

    #[test]
    fn another_account_service_key_or_sign_in_is_answered_in_full() {
        let a = snapshot(3, 4);
        let ask = |change: &dyn Fn(&mut Snapshot, &mut ServerMeta)| {
            let b = Baselines::new();
            let id = b.plan(None, &a, &server("u")).baseline.unwrap();
            let mut other = (*a).clone();
            let mut meta = server("u");
            change(&mut other, &mut meta);
            b.plan(Some(id), &Arc::new(other), &meta)
        };
        for plan in [
            ask(&|s, _| s.account = Some("other@example.test".to_owned())),
            ask(&|s, _| s.account = None),
            ask(&|_, m| m.server_url = "other".to_owned()),
            ask(&|_, m| m.server_key = "other".to_owned()),
            ask(&|s, _| s.session_epoch += 1),
        ] {
            assert!(plan.hours && plan.flows && plan.reuse.is_none(), "{plan:?}");
            assert!(plan.baseline.is_some());
        }
    }

    #[test]
    fn replies_without_a_session_or_of_a_stale_one_take_no_part() {
        let b = Baselines::new();
        let a = snapshot(3, 2);
        let id = b.plan(None, &a, &server("u")).baseline.unwrap();
        assert_eq!(b.plan(Some(id), &snapshot(0, 2), &server("u")), Plan::FULL);
        let mut stale = (*a).clone();
        stale.error_kind = Some(ControlErrorKind::StaleSession);
        assert_eq!(b.plan(Some(id), &Arc::new(stale), &server("u")), Plan::FULL);
        // And they left the slot alone.
        let again = b.plan(Some(id), &fresh(&a), &server("u"));
        assert_eq!((again.hours, again.flows), (false, false));
    }

    #[test]
    fn an_id_nobody_was_given_is_answered_in_full() {
        let b = Baselines::new();
        let a = snapshot(3, 2);
        for requested in [Some(0), Some(7), Some(u64::MAX)] {
            let plan = b.plan(requested, &a, &server("u"));
            assert!(plan.hours && plan.flows && plan.reuse.is_none());
        }
    }

    #[test]
    fn one_slot_is_all_that_is_kept() {
        let b = Baselines::new();
        let a = snapshot(3, 2);
        let first = b.plan(None, &a, &server("u")).baseline.unwrap();
        let second = b.plan(None, &a, &server("u")).baseline.unwrap();
        assert_ne!(first, second);
        // The first holder falls back to a full reply; it is never given another's lists.
        let plan = b.plan(Some(first), &fresh(&a), &server("u"));
        assert!(plan.hours && plan.flows && plan.reuse.is_none());
    }

    #[test]
    fn the_slot_shares_the_snapshot_instead_of_copying_it() {
        let b = Baselines::new();
        let a = snapshot(3, 2);
        b.plan(None, &a, &server("u"));
        assert_eq!(Arc::strong_count(&a), 2);
    }
}
