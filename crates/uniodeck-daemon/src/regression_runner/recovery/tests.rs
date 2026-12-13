// Synthetic transport only. Never interpret or execute command strings.
use super::*;
use PowerAction::*;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};
struct Permit(Arc<AtomicBool>);
impl Drop for Permit {
    fn drop(&mut self) {
        assert!(self.0.swap(false, Ordering::SeqCst));
    }
}
struct Fake {
    witness: std::path::PathBuf,
    dir: std::path::PathBuf,
    trace: Mutex<String>,
    live: Arc<AtomicBool>,
    deny: Option<Action>,
    fault: char,
    obligation: bool,
    daily: bool,
}
impl Fake {
    fn new() -> Self {
        let base = std::env::var_os("UNIODECK_TMP_DIR")
            .or_else(|| std::env::var_os("UNIODECK_STATE_DIR"))
            .filter(|v| !v.is_empty())
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| {
                let raw = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                    .parent()
                    .and_then(|p| p.parent())
                    .map(|ws| ws.join(".build_tmp").join("test-recovery-tmp"))
                    .expect("workspace root");
                let _ = std::fs::create_dir_all(&raw);
                std::fs::canonicalize(&raw).unwrap_or(raw)
            });
        assert!(!uniodeck_core::is_forbidden_ram_tmp(&base));
        std::fs::create_dir_all(&base).unwrap();
        let base = std::fs::canonicalize(&base).unwrap_or(base);
        let dir = base.join(uuid::Uuid::new_v4().to_string());
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let m = dir.metadata().unwrap();
        let witness = dir.with_extension("authority");
        let a = Anchor {
            serial: "fixture".to_owned(),
            directory: dir.clone(),
            dev: m.dev(),
            ino: m.ino(),
            active: Claim::Clear,
            digest: hex::encode(Blake2b512::digest([])),
        };
        std::fs::write(&witness, serde_json::to_vec(&a).unwrap()).unwrap();
        Self::reopen(dir, witness)
    }
    fn reopen(dir: std::path::PathBuf, witness: std::path::PathBuf) -> Self {
        Self {
            dir,
            witness,
            trace: Mutex::default(),
            live: Arc::default(),
            deny: None,
            fault: '-',
            obligation: false,
            daily: false,
        }
    }
    fn binding(&self) -> Binding<'_> {
        Binding {
            run: uuid::Uuid::new_v4(),
            serial: "fixture",
            binding: uuid::Uuid::new_v4(),
            generation: 9,
            directory: &self.dir,
        }
    }
    fn mark(&self, c: char) {
        assert!(self.live.load(Ordering::SeqCst));
        self.trace.lock().unwrap().push(c);
    }
    fn verify(&self, out: &Outcome, trace: &str, state: Recovery) {
        println!(
            "{} trace={} recovery={:?} business={:?}",
            self.dir.display(),
            self.trace.lock().unwrap(),
            out.recovery,
            out.business
        );
        assert_eq!(*self.trace.lock().unwrap(), trace);
        assert_eq!(out.recovery, state);
        if state == Recovery::Pending || matches!(out.business, RunStatus::Fail) {
            assert!(matches!(out.status(), RunStatus::Fail))
        }
        assert!(!self.live.load(Ordering::SeqCst));
        assert_eq!(
            self.dir.join("pending").exists(),
            state == Recovery::Pending && self.deny != Some(Action::Admit)
        );
    }
}
fn reject() -> AdapterError {
    AdapterError::AuthenticationRequired("fixture".into())
}
// Sequential fixture only. No real authorization or service is used.
impl Authority for Fake {
    fn load(&self, serial: &str) -> io::Result<Anchor> {
        require(serial == "fixture")?;
        Ok(serde_json::from_slice(&std::fs::read(&self.witness)?)?)
    }
    fn replace(&self, expected: &Anchor, next: &Anchor) -> io::Result<()> {
        require(&self.load("fixture")? == expected)?;
        if self.fault == 'u' && next.active == Claim::Clear {
            return Err(io::Error::other("commit refused"));
        }
        let mut file = OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(&self.witness)?;
        file.write_all(&serde_json::to_vec(next)?)?;
        file.sync_all()?;
        require(&self.load("fixture")? == next)
    }
}
#[async_trait::async_trait]
impl Host for Fake {
    async fn enter(&self, scope: &Binding<'_>, action: Action) -> AdapterResult<Box<dyn Send>> {
        assert_eq!(scope.serial, "fixture");
        if action != Action::Admit {
            let s = std::fs::read_to_string(scope.directory.join("pending")).unwrap();
            assert!(s.ends_with(&format!("intent {action:?}\n")));
            assert!(s.contains(&scope.run.to_string()));
        }
        if self.fault == 'z' && action == Action::Power(Sample) {
            std::fs::write(scope.directory.join("pending"), b"corrupt").unwrap();
        }
        // Same sampled mode after a simulated away-and-back transition.
        let generation = if (self.fault == 'g' && self.trace.lock().unwrap().ends_with('s'))
            || (self.fault == 't' && self.trace.lock().unwrap().ends_with("dr"))
        {
            11
        } else {
            9
        };
        if self.deny == Some(action) || scope.generation != generation {
            return Err(reject());
        }
        assert!(!self.live.swap(true, Ordering::SeqCst));
        Ok(Box::new(Permit(self.live.clone())))
    }
    fn plan(&self, _: &Binding<'_>) -> AdapterResult<Plan> {
        if self.fault == '?' {
            Err(reject())
        } else {
            Ok(if self.obligation {
                Plan::AlreadyRequired
            } else if self.fault == 'o' {
                Plan::ReadOnly
            } else {
                Plan::Covered
            })
        }
    }
    async fn command(&self, cmd: String, _: Duration) -> Result<(i32, String, String), String> {
        let c = if cmd.contains("UNATTENDED=") {
            'r'
        } else if cmd.contains("input_suspend") {
            'w'
        } else if cmd.contains("power-shell") {
            's'
        } else if cmd.contains("doze_brightness") {
            'd'
        } else {
            assert!(cmd.contains("backlight"));
            'b'
        };
        self.mark(c);
        if c == 'w' && self.fault == '!' {
            std::future::pending::<()>().await
        }
        if c == self.fault {
            return Ok((9, String::new(), String::new()));
        }
        let n = self.trace.lock().unwrap().matches('r').count();
        if self.fault == 'x' && n == 5 {
            return Err("lost sample".into());
        }
        let mode = u8::from(!self.daily);
        Ok((
            0,
            format!("UNATTENDED={mode}\nSOC=80\nBRI=0\nSUSP=1\nDisplay Id=0 State=0"),
            String::new(),
        ))
    }
    async fn check(&self) -> AdapterResult<bool> {
        self.mark('a');
        Ok(self.fault != 'a')
    }
    async fn collect(&self) -> AdapterResult<()> {
        self.mark('c');
        Ok(())
    }
}
fn steps() -> Vec<RegressionStep> {
    parse_regression_suite_yaml(
        "- action: power_guard\n- action: assert_telemetry",
        "fixture",
    )
    .steps
}
#[tokio::test]
async fn every_segment_stops() {
    for (action, trace) in [
        (Action::Admit, ""),
        (Action::Power(Sample), ""),
        (Action::Power(Bypass(true)), "rr"),
        (Action::Power(Suspend), "rrwr"),
        (Action::Power(BacklightOff), "rrwrs"),
        (Action::Power(DozeOff), "rrwrsb"),
    ] {
        let mut h = Fake::new();
        h.deny = Some(action);
        let out = execute(&h.binding(), &h, &steps()).await;
        h.verify(&out, trace, Recovery::Pending);
        assert!(matches!(out.business, RunStatus::Fail));
    }
}
#[tokio::test]
async fn errors_and_reentry() {
    for (fault, trace) in [
        ('?', ""),
        ('w', "rrw"),
        ('s', "rrwrs"),
        ('b', "rrwrsb"),
        ('d', "rrwrsbd"),
        ('x', "rrwrsbdrr"),
    ] {
        let mut h = Fake::new();
        h.fault = fault;
        let scope = h.binding();
        for b in [&scope, &scope, &h.binding()] {
            let out = execute(b, &h, &steps()).await;
            h.verify(&out, trace, Recovery::Pending);
        }
    }
}
#[tokio::test]
async fn cancellation_leaves_claim() {
    let mut h = Fake::new();
    h.fault = '!';
    let scope = h.binding();
    let suite = steps();
    {
        let mut task = Box::pin(execute(&scope, &h, &suite));
        assert!(futures_util::poll!(&mut task).is_pending());
        assert!(h.live.load(Ordering::SeqCst));
    }
    assert!(!h.live.load(Ordering::SeqCst));
    let out = execute(&h.binding(), &h, &suite).await;
    h.verify(&out, "rrw", Recovery::Pending);
    let log = std::fs::read_to_string(h.dir.join("pending")).unwrap();
    assert!(log.ends_with("intent Power(Bypass(true))\n"));
}
#[tokio::test]
async fn independent_finish_after_failed_check() {
    let mut h = Fake::new();
    h.obligation = true;
    h.fault = 'a';
    let suite = parse_regression_suite_yaml(
        "- action: assert_telemetry\n- action: shell\n  command: placeholder\n- action: power_guard\n  verify_screen_off_dual_sample: false",
        "fixture",
    );
    let scope = h.binding();
    let out = execute(&scope, &h, &suite.steps).await;
    h.verify(&out, "arrwrsbdrrc", Recovery::Verified);
    assert!(matches!(out.business, RunStatus::Fail));
    assert!(out.rows[1..].iter().all(|r| r.skipped));
    assert_eq!(
        execute(&scope, &h, &suite.steps).await.recovery,
        Recovery::Pending
    );
    assert_eq!(*h.trace.lock().unwrap(), "arrwrsbdrrc");
}
#[tokio::test]
async fn daily_and_collection() {
    for (required, deny, trace, state) in [
        (false, None, "rc", Recovery::NotRequired),
        (true, None, "r", Recovery::Pending),
        (false, Some(Action::Collect), "r", Recovery::Pending),
    ] {
        let mut h = Fake::new();
        h.daily = true;
        h.obligation = required;
        h.deny = deny;
        let out = execute(&h.binding(), &h, &steps()).await;
        h.verify(&out, trace, state);
        assert!(matches!(out.business, RunStatus::Fail));
    }
}
#[tokio::test]
async fn successful_business_still_needs_authorized_finish() {
    for (deny, trace, state) in [
        (Some(Action::Finish(Sample)), "rrwra", Recovery::Pending),
        (None, "rrwrarrwrsbdrrc", Recovery::Verified),
    ] {
        let mut h = Fake::new();
        h.deny = deny;
        let suite = parse_regression_suite_yaml(
            "- action: power_guard\n  bypass_soc_pct: 0\n  verify_screen_off_dual_sample: false\n- action: assert_telemetry",
            "fixture",
        );
        let out = execute(&h.binding(), &h, &suite.steps).await;
        h.verify(&out, trace, state);
        assert!(matches!(out.business, RunStatus::Pass));
    }
}

#[tokio::test]
async fn no_coverage_or_generation_change() {
    for (fault, trace) in [('o', "rr"), ('g', "rrwrs"), ('t', "rrwrsbdr")] {
        let mut h = Fake::new();
        h.fault = fault;
        let out = execute(&h.binding(), &h, &steps()).await;
        h.verify(&out, trace, Recovery::Pending);
    }
}
#[tokio::test]
async fn interrupted_finish_never_collects() {
    let mut h = Fake::new();
    h.obligation = true;
    h.fault = 'a';
    h.deny = Some(Action::Finish(DozeOff));
    let suite = parse_regression_suite_yaml(
        "- action: assert_telemetry\n- action: power_guard",
        "fixture",
    );
    let out = execute(&h.binding(), &h, &suite.steps).await;
    h.verify(&out, "arrwrsb", Recovery::Pending);
    let s = std::fs::read_to_string(h.dir.join("pending")).unwrap();
    assert!(s.contains("command_ok BacklightOff") && !s.contains("command_ok DozeOff"));
}

#[tokio::test]
async fn first_read_after_sync_error() {
    let mut h = Fake::new();
    h.daily = true;
    let first = h.binding();
    FAIL_DIR_SYNC.with(|v| v.set(true));
    let out = execute(&first, &h, &steps()).await;
    assert_eq!(out.recovery, Recovery::Pending);
    assert!(!h.dir.join("pending").exists());
    let next = execute(&h.binding(), &h, &steps()).await;
    println!(
        "unlink sync fault then new run: {:?} trace={}",
        next.recovery,
        h.trace.lock().unwrap()
    );
    assert_eq!(*h.trace.lock().unwrap(), "rc");
    assert_eq!(next.recovery, Recovery::Pending);
}
#[tokio::test]
async fn first_read_after_directory_change() {
    let mut h = Fake::new();
    h.fault = 'w';
    let out = execute(&h.binding(), &h, &steps()).await;
    assert_eq!(out.recovery, Recovery::Pending);
    let other = Fake::new();
    let mut switched = h.binding();
    switched.directory = &other.dir;
    let next = execute(&switched, &h, &steps()).await;
    println!(
        "new directory: {:?} trace={}",
        next.recovery,
        h.trace.lock().unwrap()
    );
    assert_eq!(*h.trace.lock().unwrap(), "rrw");
}

#[tokio::test]
async fn first_read_reopen_and_corruption() {
    for fault in [
        "clean",
        "missing",
        "damaged",
        "unknown",
        "truncated",
        "deleted",
        "marker",
        "other",
        "substitute",
        "renamed",
        "alias",
        "wrong_entity",
        "bad_mode",
        "busy",
        "sync",
        "commit",
    ] {
        let mut h = Fake::new();
        h.daily = true;
        assert!(check_before_read(&h, "fixture", &h.dir).is_ok());
        if fault == "sync" {
            FAIL_DIR_SYNC.with(|v| v.set(true));
        }
        if fault == "commit" {
            h.fault = 'u'
        }
        if fault == "busy" {
            h.daily = false;
            h.fault = 'w'
        }
        let scope = h.binding();
        let log = h.dir.join(scope.run.to_string());
        let result = execute(&scope, &h, &steps()).await;
        if matches!(fault, "sync" | "commit" | "busy") {
            assert_eq!(result.recovery, Recovery::Pending);
            assert_eq!(
                h.load("fixture").unwrap().active,
                Claim::Pending(*scope.run.as_bytes())
            );
            assert_eq!(h.dir.join("pending").exists(), fault == "busy");
        } else {
            assert_eq!(result.recovery, Recovery::NotRequired);
        }
        let mut dir = h.dir.clone();
        let witness = h.witness.clone();
        drop(h);
        match fault {
            "missing" => std::fs::remove_file(&witness).unwrap(),
            "damaged" => std::fs::write(&witness, b"{").unwrap(),
            "unknown" => std::fs::write(dir.join("extra"), b"?").unwrap(),
            "truncated" => std::fs::write(log, b"fake complete Verified\n").unwrap(),
            "deleted" => std::fs::remove_file(log).unwrap(),
            "marker" => std::fs::write(dir.join("pending"), b"").unwrap(),
            "other" => dir = Fake::new().dir,
            "substitute" => {
                let old = dir.with_extension("old");
                std::fs::rename(&dir, &old).unwrap();
                std::fs::rename(Fake::new().dir, &dir).unwrap();
                std::fs::copy(old.join(log.file_name().unwrap()), log).unwrap();
            }
            "renamed" => {
                let old = dir.clone();
                dir = dir.with_extension("moved");
                std::fs::rename(old, &dir).unwrap();
            }
            "alias" => {
                let old = dir.clone();
                dir = dir.with_extension("alias");
                std::os::unix::fs::symlink(old, &dir).unwrap();
            }
            "wrong_entity" => {
                let mut a: Anchor =
                    serde_json::from_slice(&std::fs::read(&witness).unwrap()).unwrap();
                a.serial = "other".into();
                std::fs::write(&witness, serde_json::to_vec(&a).unwrap()).unwrap();
            }
            "bad_mode" => {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
            }
            "busy" => std::fs::remove_file(dir.join("pending")).unwrap(),
            _ => {}
        }
        let mut restart = Fake::reopen(dir, witness);
        restart.daily = true;
        let clear = check_before_read(&restart, "fixture", &restart.dir).is_ok();
        let out = execute(&restart.binding(), &restart, &steps()).await;
        let trace = restart.trace.lock().unwrap();
        println!(
            "restart {fault}: clear={clear} trace={trace:?} recovery={:?}",
            out.recovery
        );
        assert_eq!(clear, fault == "clean");
        if clear {
            assert_eq!(*trace, "rc");
            assert_eq!(out.recovery, Recovery::NotRequired)
        } else {
            assert!(trace.is_empty());
            assert_eq!(out.recovery, Recovery::Pending)
        }
    }
}

#[tokio::test]
async fn first_read_corrupt_while_queued() {
    let mut h = Fake::new();
    h.fault = 'z';
    let out = execute(&h.binding(), &h, &steps()).await;
    h.verify(&out, "", Recovery::Pending);
    assert!(check_before_read(&h, "fixture", &h.dir).is_err());
}
