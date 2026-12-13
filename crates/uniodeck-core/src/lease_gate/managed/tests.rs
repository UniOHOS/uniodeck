use super::*;
use crate::lease_gate::{DrainTimeoutPolicy, LeaseGateConfig, LeaseGateManager, TokenConfig};
use parking_lot::Mutex;
use std::time::Duration;
use uniodeck_adapters::{ExternalLeaseState, StaticUnlockedLeaseProvider};

struct Synthetic(Mutex<Option<Observation>>);
impl Authority for Synthetic {
    fn observe(&self) -> Option<Observation> {
        self.0.lock().clone()
    }
}

fn agent() -> CallerAuth {
    CallerAuth::Agent {
        token: "a".into(),
        caller_session_id: "alpha:Case".into(),
    }
}
fn human() -> CallerAuth {
    CallerAuth::Human { token: "h".into() }
}
fn read() -> Access {
    Access::ActiveRead("probe".into())
}
fn write() -> Access {
    Access::Mutation("input".into())
}
fn fixture(human: bool, access: Access) -> Observation {
    let trusted = Binding {
        executor: if human { "human:Alice" } else { "alpha:Case" }.into(),
        human,
        entity: "D".into(),
        task: "T".into(),
        window: (5, 10),
        access,
        revision: 1,
    };
    Observation {
        current: vec![trusted.clone()],
        trusted,
        now: 5,
        original_fresh: true,
        authorized: true,
        continuously_locked: true,
    }
}
fn setup() -> (Arc<LeaseGate>, Arc<Synthetic>) {
    let cfg = LeaseGateConfig {
        drain_timeout: Duration::from_millis(1),
        drain_timeout_policy: DrainTimeoutPolicy::ForceHumanOwned,
        ..Default::default()
    };
    let mgr = LeaseGateManager::new(
        TokenConfig::new("h", "a"),
        Arc::new(StaticUnlockedLeaseProvider),
        cfg,
    );
    let gate = mgr.gate_for("D");
    drop(mgr);
    let mut owned = Arc::try_unwrap(gate).unwrap();
    let source = Arc::new(Synthetic(Mutex::new(Some(fixture(false, read())))));
    owned.authority = Some(source.clone());
    (Arc::new(owned), source)
}

#[tokio::test]
async fn production_unbound_even_after_pause() {
    let mgr = LeaseGateManager::new(
        TokenConfig::new("h", "a"),
        Arc::new(StaticUnlockedLeaseProvider),
        Default::default(),
    );
    let g = mgr.gate_for("D");
    g.request_takeover(&human(), "idle").unwrap();
    let mut touches = 0;
    for c in [agent(), human()] {
        for scope in [read(), write()] {
            if let Ok(op) = g.queue_access(&c, scope).and_then(PendingAccess::begin) {
                touches += 1;
                op.finish_at_safe_point();
            }
        }
    }
    assert_eq!(touches, 0);
    assert_eq!(
        g.status("alpha:Case").await.external_lease.state,
        ExternalLeaseState::ParseErrorFailClosed
    );
}

#[test]
fn both_roles_fail_closed_at_queue_and_execution() {
    for is_human in [false, true] {
        let (g, s) = setup();
        let c = if is_human {
            g.request_takeover(&human(), "idle").unwrap();
            human()
        } else {
            agent()
        };
        for access in [read(), write()] {
            let valid = fixture(is_human, access.clone());
            let mut touches = 0;
            let cases: [fn(&mut Observation); 16] = [
                |x| x.current.clear(),
                |x| x.current.push(x.trusted.clone()),
                |x| x.current[0].executor = "other:Case".into(),
                |x| x.current[0].executor = x.trusted.executor.to_lowercase(),
                |x| x.current[0].entity = "other".into(),
                |x| x.current[0].task.clear(),
                |x| x.current[0].window = (0, 20),
                |x| x.current[0].access = Access::Mutation("other".into()),
                |x| x.now = 4,
                |x| x.now = 10,
                |x| x.authorized = false,
                |x| x.original_fresh = false,
                |x| x.continuously_locked = false,
                |x| x.trusted.human = !x.trusted.human,
                |x| {
                    x.trusted.executor = "Case".into();
                    x.current[0] = x.trusted.clone()
                },
                |x| {
                    x.trusted.entity = "wrong".into();
                    x.current[0] = x.trusted.clone()
                },
            ];
            for invalidate in cases {
                *s.0.lock() = Some(valid.clone());
                let q = g.queue_access(&c, access.clone()).unwrap();
                let mut bad = valid.clone();
                invalidate(&mut bad);
                *s.0.lock() = Some(bad);
                assert!(g.queue_access(&c, access.clone()).is_err());
                if let Ok(op) = q.begin() {
                    touches += 1;
                    op.finish_at_safe_point();
                }
            }
            assert_eq!(touches, 0);
            *s.0.lock() = Some(valid);
            let mut op = g.queue_access(&c, access.clone()).unwrap().begin().unwrap();
            op.revalidate().unwrap();
            touches += 1;
            *s.0.lock() = None;
            if op.revalidate().is_ok() {
                touches += 1;
            }
            *s.0.lock() = Some(fixture(is_human, access.clone()));
            assert!(op.revalidate().is_err());
            assert_eq!(touches, 1);
            op.finish_at_safe_point();
        }
    }
}

#[tokio::test]
async fn pause_drain_timeout_handback_and_stale_queue() {
    let (g, s) = setup();
    let queued = g.queue_access(&agent(), read()).unwrap();
    let mut op = g.queue_access(&agent(), read()).unwrap().begin().unwrap();
    assert!(g.takeover_and_wait_drain(&human(), "idle").await.is_err());
    assert_eq!(g.state(), LeaseGateState::DrainingAtomic);
    assert!(op.revalidate().is_err());
    assert!(g.force_unlock(&human(), "early").is_err());
    *s.0.lock() = Some(fixture(true, write()));
    assert!(g.queue_access(&human(), write()).is_err());
    op.finish_at_safe_point();
    assert_eq!(g.state(), LeaseGateState::HumanOwned);
    let h = g.queue_access(&human(), write()).unwrap().begin().unwrap();
    assert!(g.handback(&human(), "idle", None).is_err());
    h.finish_at_safe_point();
    *s.0.lock() = Some(fixture(false, read()));
    assert!(g.queue_access(&agent(), read()).is_err());
    g.handback(&human(), "idle", None).unwrap();
    assert!(queued.begin().is_err());
    g.queue_access(&agent(), read())
        .unwrap()
        .begin()
        .unwrap()
        .finish_at_safe_point();
}

#[test]
fn cancellation_is_not_safe_completion() {
    let (g, _) = setup();
    drop(g.queue_access(&agent(), read()).unwrap().begin().unwrap());
    assert!(
        !g.request_takeover(&human(), "idle")
            .unwrap()
            .drained_immediately
    );
    assert_eq!(g.state(), LeaseGateState::DrainingAtomic);
}

#[test]
fn revision_and_scope_cannot_be_substituted() {
    let (g, s) = setup();
    assert!(g.queue_access(&agent(), write()).is_err());
    assert!(g.queue_access(&human(), read()).is_err());
    let forged = CallerAuth::Agent {
        token: "a".into(),
        caller_session_id: "other:Case".into(),
    };
    assert!(g.queue_access(&forged, read()).is_err());
    let queued = g.queue_access(&agent(), read()).unwrap();
    let mut newer = fixture(false, read());
    newer.trusted.revision += 1;
    newer.current[0] = newer.trusted.clone();
    *s.0.lock() = Some(newer);
    assert!(queued.begin().is_err());
}

#[test]
fn heartbeat_loss_cannot_resume_automation_or_authorize_input() {
    let (gate, s) = setup();
    gate.request_takeover(&human(), "idle").unwrap();
    gate.inner.lock().config.human_ws_timeout = Duration::ZERO;
    assert!(gate.poll_human_timeout().is_none());
    assert_eq!(gate.state(), LeaseGateState::HumanOwned);
    assert!(gate.queue_access(&agent(), read()).is_err());
    *s.0.lock() = Some(fixture(true, write()));
    assert!(gate.queue_access(&human(), write()).is_err());
}

#[tokio::test]
async fn role_tokens_and_legacy_status_cannot_grant_managed_access() {
    let (gate, _) = setup();
    let bad = CallerAuth::Agent {
        token: "bad".into(),
        caller_session_id: "alpha:Case".into(),
    };
    assert!(matches!(
        gate.queue_access(&bad, read()),
        Err(LeaseGateError::Unauthorized)
    ));
    assert!(gate.authorize_mutation(&agent()).await.is_err());
    assert!(gate.begin_atomic_op(&human(), "input").await.is_err());
    assert!(gate.begin_atomic_op(&agent(), "probe").await.is_err());
}
