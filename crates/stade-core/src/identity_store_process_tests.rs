use super::*;
use std::{
    fs,
    path::PathBuf,
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

const DEADLINE: Duration = Duration::from_secs(15);
const CRASH: &str =
    "identity_store::apple::tests::process_tests::real_migration_process_interruption";
const RACE: &str = "identity_store::apple::tests::process_tests::real_migration_cross_process_race";

struct Fixture {
    identity: Identity,
    id: String,
    directory: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let identity = Identity::generate().unwrap();
        let id = storage_id(&identity);
        let directory = std::env::temp_dir().join(format!("stade-keychain-probe-{id}"));
        fs::create_dir(&directory).unwrap();
        let fixture = Self {
            identity,
            id,
            directory,
        };
        set_generic_password_options(
            encode_record(&fixture.identity).as_slice(),
            legacy_options(&fixture.id),
        )
        .unwrap();
        assert!(matches!(
            open(&fixture.id),
            Err(IdentityStorageError::StoredIdentityNotFound)
        ));
        fixture
    }

    fn start(&self, test: &str, phase: &str, slot: &str, expectation: &str) -> Worker {
        let barrier = self.directory.join(slot);
        let child = Command::new(std::env::current_exe().unwrap())
            .args([test, "--ignored", "--exact"])
            .env("STADE_MIGRATION_TEST_ID", &self.id)
            .env("STADE_MIGRATION_TEST_PHASE", phase)
            .env("STADE_MIGRATION_TEST_BARRIER", &barrier)
            .env("STADE_MIGRATION_TEST_EXPECT", expectation)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        Worker { child, barrier }
    }

    fn assert_state(&self, legacy: bool, protected: bool) {
        match (legacy, find_generic_password(None, SERVICE, &self.id)) {
            (true, Ok((bytes, _))) => {
                assert!(bytes.as_ref() == encode_record(&self.identity).as_slice())
            }
            (false, Err(error)) => assert_eq!(error.code(), -25300),
            _ => panic!("unexpected legacy record state"),
        }
        match (protected, open(&self.id)) {
            (true, Ok(identity)) => assert!(
                identity.secret_seeds().as_slice() == self.identity.secret_seeds().as_slice()
            ),
            (false, Err(IdentityStorageError::StoredIdentityNotFound)) => {}
            _ => panic!("unexpected protected record state"),
        }
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        if let Ok((_, item)) = find_generic_password(None, SERVICE, &self.id) {
            item.delete();
        }
        let _ = delete(&self.identity);
        let _ = fs::remove_dir_all(&self.directory);
    }
}

struct Worker {
    child: Child,
    barrier: PathBuf,
}

impl Worker {
    fn wait_until_ready(&mut self) {
        let deadline = Instant::now() + DEADLINE;
        while !self.barrier.with_extension("ready").exists() {
            assert!(
                Instant::now() < deadline && self.child.try_wait().unwrap().is_none(),
                "worker did not reach barrier"
            );
            thread::sleep(Duration::from_millis(10));
        }
    }

    fn release(&self) {
        fs::write(self.barrier.with_extension("go"), []).unwrap();
    }

    fn wait(&mut self, expected_success: bool) {
        let deadline = Instant::now() + DEADLINE;
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                assert_eq!(status.success(), expected_success);
                return;
            }
            assert!(Instant::now() < deadline, "worker timed out");
            thread::sleep(Duration::from_millis(10));
        }
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        if matches!(self.child.try_wait(), Ok(None)) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

fn run_worker() -> bool {
    let Ok(id) = std::env::var("STADE_MIGRATION_TEST_ID") else {
        return false;
    };
    let phase = std::env::var("STADE_MIGRATION_TEST_PHASE").unwrap();
    let barrier = PathBuf::from(std::env::var_os("STADE_MIGRATION_TEST_BARRIER").unwrap());
    let result = migrate_at(&id, |stage| {
        if stage == phase {
            fs::write(barrier.with_extension("ready"), []).unwrap();
            let deadline = Instant::now() + DEADLINE;
            while !barrier.with_extension("go").exists() {
                assert!(Instant::now() < deadline, "worker barrier timed out");
                thread::sleep(Duration::from_millis(10));
            }
        }
    });
    match std::env::var("STADE_MIGRATION_TEST_EXPECT")
        .unwrap()
        .as_str()
    {
        "success" => assert!(result.is_ok()),
        "conflict" => assert!(matches!(
            result,
            Err(IdentityStorageError::InvalidStoredIdentity)
        )),
        _ => panic!("unexpected test worker mode"),
    }
    true
}

#[test]
#[ignore = "requires a signed app in an isolated macOS graphical account"]
fn real_migration_process_interruption() {
    if run_worker() {
        return;
    }
    for (phase, legacy, protected) in [
        ("before_write", true, false),
        ("after_write", true, true),
        ("before_delete", true, true),
        ("after_delete", false, true),
    ] {
        let fixture = Fixture::new();
        let mut worker = fixture.start(CRASH, phase, "crash", "success");
        worker.wait_until_ready();
        worker.child.kill().unwrap();
        worker.wait(false);
        fixture.assert_state(legacy, protected);
        fixture.start(CRASH, "", "retry", "success").wait(true);
        fixture.assert_state(false, true);
        println!("keychain_resilience {phase} PASS");
    }
}

#[test]
#[ignore = "requires a signed app in an isolated macOS graphical account"]
fn real_migration_cross_process_race() {
    if run_worker() {
        return;
    }
    let fixture = Fixture::new();
    let mut first = fixture.start(RACE, "before_write", "first", "success");
    let mut second = fixture.start(RACE, "before_write", "second", "success");
    first.wait_until_ready();
    second.wait_until_ready();
    first.release();
    first.wait(true);
    second.release();
    second.wait(true);
    fixture.assert_state(false, true);
    println!("keychain_resilience duplicate_writers PASS");

    let fixture = Fixture::new();
    let mut worker = fixture.start(RACE, "before_write", "conflict", "conflict");
    worker.wait_until_ready();
    let malformed = b"synthetic-invalid-record";
    set_generic_password_options(malformed, options(&fixture.id)).unwrap();
    worker.release();
    worker.wait(true);
    assert!(generic_password(options(&fixture.id)).unwrap().as_slice() == malformed);
    assert!(
        find_generic_password(None, SERVICE, &fixture.id)
            .unwrap()
            .0
            .as_ref()
            == encode_record(&fixture.identity).as_slice()
    );
    println!("keychain_resilience conflicting_writer PASS");
}
