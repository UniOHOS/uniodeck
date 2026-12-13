#![allow(clippy::unwrap_used)]
//! Public API only. No cfg(test) backdoor in the linked uniodeck_core library.
#![cfg(target_os = "linux")]
use parking_lot::Mutex;
use sha2::{Digest, Sha256};
use std::{fs, path::PathBuf, sync::Arc, time::Duration};
use uniodeck_adapters::ExternalLeaseState;
use uniodeck_core::lease_gate::managed::single_read::OriginalVersion;
use uniodeck_core::lease_gate::managed::{
    Access, PendingAccess,
    single_read::{ReadController, ReadEvidence, ReadGrant, TrustedReadWindow},
};
use uniodeck_core::{
    CallerAuth, LeaseGate, LeaseGateError, LeaseGateManager, RegistryWatcher, TokenConfig,
};

const BODY: &str = include_str!("fixtures/home_full.md");
const OWNER: &str = "orca_session_id:11111111-1111-4111-8111-111111111111";
struct Control(Mutex<Option<ReadEvidence>>);
impl TrustedReadWindow for Control {
    fn current(&self) -> Option<ReadEvidence> {
        self.0.lock().clone()
    }
}
fn agent(id: &str) -> CallerAuth {
    CallerAuth::Agent {
        token: "agent".into(),
        caller_session_id: id.into(),
    }
}
fn human() -> CallerAuth {
    CallerAuth::Human {
        token: "human".into(),
    }
}
struct Fixture {
    dir: tempfile::TempDir,
    path: PathBuf,
    mgr: LeaseGateManager,
    gate: Arc<LeaseGate>,
    issuer: ReadController,
    control: Arc<Control>,
}
impl Fixture {
    fn new() -> Self {
        let root = std::env::var_os("UNIODECK_STATE_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                    .parent()
                    .and_then(|p| p.parent())
                    .expect("crate lives two levels below workspace root")
                    .join(".build_tmp/test-state")
            });
        assert!(!uniodeck_core::is_forbidden_ram_tmp(&root));
        fs::create_dir_all(&root).unwrap();
        let root = fs::canonicalize(&root).unwrap();
        assert!(!uniodeck_core::is_forbidden_ram_tmp(&root));
        let dir = tempfile::tempdir_in(root).unwrap();
        let path = dir.path().join("synthetic.md");
        let (mgr, issuer) = LeaseGateManager::single_reader(
            TokenConfig::new("human", "agent"),
            Default::default(),
            path.clone(),
            "PHYSICAL-A",
        )
        .unwrap();
        let gate = mgr.gate_for("PHYSICAL-A");
        let f = Self {
            dir,
            path,
            mgr,
            gate,
            issuer,
            control: Arc::new(Control(Mutex::new(None))),
        };
        f.seed(BODY);
        f
    }
    fn seed(&self, body: &str) {
        fs::write(&self.path, body).unwrap();
        // Synthetic designated registrar and controller. No real table or lock.
        *self.control.0.lock() = Some(ReadEvidence {
            grant: ReadGrant {
                executor: OWNER.into(),
                human: false,
                entity: "PHYSICAL-A".into(),
                task: "9001".into(),
                resource: "SIM-1".into(),
                allowed: "telemetry".into(),
                recovery: "停止读取并核无残留".into(),
                handback: "待双采核验".into(),
                window_ms: (946684800000, 946685100000),
                scope: "telemetry".into(),
                revision: 7,
                original_version: OriginalVersion::from_metadata(
                    &fs::metadata(&self.path).unwrap(),
                )
                .unwrap(),
                original_sha256: Sha256::digest(body.as_bytes()).into(),
            },
            now_ms: 946684800001,
            authorized: true,
            original_current: true,
            continuously_locked: true,
        });
    }
    fn change(&self, update: impl FnOnce(&mut ReadEvidence)) {
        update(self.control.0.lock().as_mut().unwrap())
    }
    fn queue(
        &self,
        gate: &Arc<LeaseGate>,
        caller: &CallerAuth,
        scope: &str,
    ) -> Result<PendingAccess, LeaseGateError> {
        let proof = self.issuer.approve(self.control.clone())?;
        gate.queue_approved_read(caller, scope, proof)
    }
    fn request(&self) -> Result<PendingAccess, LeaseGateError> {
        self.queue(&self.gate, &agent(OWNER), "telemetry")
    }
}
fn execute(
    q: Result<PendingAccess, LeaseGateError>,
    touches: &mut u32,
) -> Result<(), LeaseGateError> {
    let mut op = q?.begin()?;
    let allowed = op.revalidate();
    if allowed.is_ok() {
        *touches += 1;
    }
    op.finish_at_safe_point();
    allowed
}

#[tokio::test]
async fn approved_single_read_and_role_boundaries() {
    let f = Fixture::new();
    let mtime = fs::metadata(&f.path).unwrap().modified().unwrap();
    let mut touches = 0;
    execute(f.request(), &mut touches).unwrap();
    assert_eq!(touches, 1);
    assert_eq!(fs::read_to_string(&f.path).unwrap(), BODY);
    assert_eq!(mtime, fs::metadata(&f.path).unwrap().modified().unwrap());
    let mut denied = 0;
    let other = Fixture::new();
    for q in [
        f.queue(&f.mgr.gate_for("SIM-2"), &agent(OWNER), "telemetry"),
        f.queue(&other.gate, &agent(OWNER), "telemetry"),
        f.queue(&f.gate, &agent(OWNER), "capture"),
        f.queue(&f.gate, &human(), "telemetry"),
        f.gate
            .queue_access(&agent(OWNER), Access::ActiveRead("telemetry".into())),
        f.gate
            .queue_access(&agent(OWNER), Access::Mutation("telemetry".into())),
    ] {
        assert!(execute(q, &mut denied).is_err())
    }
    assert!(f.gate.authorize_mutation(&agent(OWNER)).await.is_err());
    for id in [
        "orca_session_id:Past",
        "orca_session_id:Registrar",
        "other:Case-A",
        "Case-A",
        "orca_session_id:case-a",
    ] {
        assert!(execute(f.queue(&f.gate, &agent(id), "telemetry"), &mut denied).is_err());
        f.change(|e| e.grant.executor = id.into());
        assert!(execute(f.queue(&f.gate, &agent(id), "telemetry"), &mut denied).is_err());
        f.change(|e| e.grant.executor = OWNER.into());
    }
    let q = f.request().unwrap();
    f.gate.request_takeover(&human(), "idle").unwrap();
    assert!(execute(Ok(q), &mut denied).is_err());
    assert!(execute(f.request(), &mut denied).is_err());
    assert!(execute(f.queue(&f.gate, &human(), "telemetry"), &mut denied).is_err());
    f.change(|e| e.grant.human = true);
    execute(f.queue(&f.gate, &human(), "telemetry"), &mut touches).unwrap();
    assert_eq!((touches, denied), (2, 0));
    println!("single-device agent=1 human=1 denied_touches={denied}");
}

#[test]
fn invalid_current_slot_with_matching_digest() {
    let f = Fixture::new();
    let mut touches = 0;
    f.seed(&format!("{BODY}\n| 真机锁状态 | IDLE |"));
    execute(f.request(), &mut touches).unwrap();
    assert_eq!(touches, 1);
    touches = 0;
    for doc in [
        format!("{BODY}\n## 三、历史\n| 真机锁状态 | IDLE |\n| 持锁会话 | old:user |"),
        include_str!("fixtures/slot_fixture.md").into(),
        BODY.replace("事项=9001；", ""),
        BODY.replace("事项=9001", "事项=9001；事项=9001"),
        BODY.replace("资源=SIM-1；", ""),
        BODY.replace("资源=SIM-1", "资源=PHYSICAL-A"),
        BODY.replace("窗口=[", "窗口=("),
        BODY.replace("允许=telemetry", "允许=write"),
        BODY.replace("恢复=停止读取并核无残留", "恢复=未定"),
        BODY.replace("归还=待双采核验", "归还=已归还"),
        BODY.replace("LOCKED", "IDLE"),
        BODY.replace("LOCKED", "LOCKED expired"),
        BODY.replace("一、当前", "二、历史"),
        BODY.replace("持锁会话", "历史持锁会话"),
        BODY.replace("持锁会话", "唯一登记人"),
        BODY.replace("当前实机锚点", "目标设备"),
        BODY.replace("授锁", "未知"),
        BODY.replace("SIM-1", "SIM-2"),
        BODY.replace(
            OWNER,
            "orca_session_id:22222222-2222-4222-8222-222222222222",
        ),
        BODY.replace(OWNER, "legacy:Case-A"),
        BODY.replace(OWNER, "orca_session_id:case-a"),
        BODY.replace(
            OWNER,
            "orca_session_id:11111111-1111-4111-8111-111111111111 orca_session_id:Other",
        ),
        BODY.replace("最近释放会话", "持锁会话"),
        BODY.replace("最近释放会话", "锁状态"),
        BODY.replace(OWNER, ""),
        format!("{BODY}\n{BODY}"),
        format!("| **锁状态** | IDLE |\n{BODY}"),
        format!("```md\n{BODY}\n```"),
        format!(
            "{}\n| 唯一登记人 | {OWNER} |",
            BODY.replace(OWNER, "无（空闲）")
        ),
        BODY.replace("字段 | 当前值", "字段 | 历史值"),
        BODY.replace("持锁会话", "上一持锁会话")
            .replace("唯一登记人 |", "持锁会话 |"),
    ] {
        f.seed(&doc);
        assert!(execute(f.request(), &mut touches).is_err(), "{doc}");
    }
    assert_eq!(touches, 0);
    println!("malformed_or_ambiguous_touches={touches}");
}

#[test]
fn recheck_control_at_execution_and_each_step() {
    let f = Fixture::new();
    let mut touches = 0;
    let invalidate: [fn(&mut ReadEvidence); 10] = [
        |e| e.now_ms = 99,
        |e| e.now_ms = 946685100000,
        |e| e.authorized = false,
        |e| e.original_current = false,
        |e| e.continuously_locked = false,
        |e| e.grant.revision += 1,
        |e| e.grant.task.clear(),
        |e| e.grant.entity = "SIM-2".into(),
        |e| e.grant.scope = "shell".into(),
        |e| e.grant.original_sha256 = [0; 32],
    ];
    for change in invalidate {
        f.seed(BODY);
        let q = f.request().unwrap();
        f.change(change);
        assert!(execute(Ok(q), &mut touches).is_err());
        f.seed(BODY);
        let mut op = f.request().unwrap().begin().unwrap();
        f.change(change);
        if op.revalidate().is_ok() {
            touches += 1
        }
        op.finish_at_safe_point();
    }
    f.seed(BODY);
    let q = f.request().unwrap();
    *f.control.0.lock() = None;
    assert!(execute(Ok(q), &mut touches).is_err());
    assert!(execute(f.request(), &mut touches).is_err());
    assert_eq!(touches, 0);
    println!("revoked_touches={touches}");
}

#[test]
fn replacement_cache_and_symlinks() {
    let f = Fixture::new();
    let mut touches = 0;
    let watch = RegistryWatcher::with_debounce(&f.path, Duration::from_secs(60)).unwrap();
    let q = f.request().unwrap();
    let next = f.dir.path().join("next");
    fs::write(&next, BODY).unwrap();
    fs::rename(&next, &f.path).unwrap();
    assert!(execute(Ok(q), &mut touches).is_err());
    assert!(execute(f.request(), &mut touches).is_err());
    f.seed(BODY);
    f.change(|e| e.grant.revision += 1);
    let mut op = f.request().unwrap().begin().unwrap();
    fs::write(&f.path, BODY.replace(OWNER, "other:Case-A")).unwrap();
    assert_eq!(watch.snapshot(OWNER).state, ExternalLeaseState::HeldBySelf);
    if op.revalidate().is_ok() {
        touches += 1
    }
    op.finish_at_safe_point();
    assert!(execute(f.request(), &mut touches).is_err());
    f.seed(BODY);
    let q = f.request().unwrap();
    fs::rename(&f.path, &next).unwrap();
    assert!(execute(Ok(q), &mut touches).is_err());
    std::os::unix::fs::symlink(&next, &f.path).unwrap();
    assert!(execute(f.request(), &mut touches).is_err());
    assert_eq!(touches, 0);
    println!("replaced_or_cached_touches={touches}");
}
