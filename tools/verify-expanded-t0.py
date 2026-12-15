import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile

root = Path(__file__).resolve().parents[1]
cargo_home = Path(os.environ.get("CARGO_HOME", Path.home() / ".cargo"))
archives = list((cargo_home / "registry/cache").glob("*/ml-dsa-0.1.2.crate"))
checksum = "6f6d49c3f3f0e10e18ca975ffda66f8da0ec36521c1d911adcbc521bf0743f5c"
source_archive = next((path for path in archives if hashlib.sha256(path.read_bytes()).hexdigest() == checksum), None)
if source_archive is None:
    raise SystemExit("The locked RustCrypto ml-dsa archive is missing")

def insert_before(path, anchor, addition):
    source = path.read_text()
    if source.count(anchor) != 1:
        raise SystemExit(f"Could not locate the expected source anchor in {path.name}")
    path.write_text(source.replace(anchor, addition + anchor))

with tempfile.TemporaryDirectory(prefix="stade-strict-expanded-t0-") as temporary:
    scratch = Path(temporary)
    with tarfile.open(source_archive) as archive:
        archive.extractall(scratch, filter="data")
    upstream = scratch / "ml-dsa-0.1.2"
    insert_before(
        upstream / "src/signing.rs",
        "impl<P: MlDsaParams> signature::Keypair for ExpandedSigningKey<P> {",
        """impl<P: MlDsaParams> ExpandedSigningKey<P> {
    pub fn expanded_t0_matches(&self) -> bool {
        let product = &self.A_hat * &self.s1_hat;
        let t = &product.ntt_inverse() + &self.s2;
        let (_, expected_t0) = t.power2round();
        self.t0.ct_eq(&expected_t0).into()
    }
}

""",
    )
    isolated = scratch / "sdk"
    shutil.copytree(root / "crates", isolated / "crates")
    for name in ("Cargo.toml", "Cargo.lock"):
        shutil.copyfile(root / name, isolated / name)
    crate = isolated / "crates/stade-core"
    insert_before(
        crate / "src/legacy.rs",
        "        if signing_key.verifying_key().to_bytes() != expected.to_bytes() {",
        """        if !signing_key.expanded_t0_matches() {
            return Err(CoreError::InvalidLegacyKey);
        }
""",
    )
    tests = crate / "tests/bc_legacy_keys.rs"
    with tests.open("a") as output:
        output.write("""
#[test]
fn rejects_a_structurally_inconsistent_t0() {
    let original = include_bytes!("fixtures/mldsa65_expanded_private.bin");
    let public = include_bytes!("fixtures/mldsa65_public.bin");
    for offset in [1536, 2048, 3000, 4031] {
        let mut damaged = *original;
        damaged[offset] ^= 1;
        assert!(matches!(
            LegacyMlDsa65::import_from_authenticated_storage(&damaged, public),
            Err(CoreError::InvalidLegacyKey)
        ));
    }
}
""")
    env = os.environ.copy()
    env["CARGO_TARGET_DIR"] = str(root / "target/strict-expanded-t0")
    subprocess.run([
        "cargo", "+1.98.1", "test", "--offline", "--manifest-path", isolated / "Cargo.toml",
        "--config", f'patch.crates-io.ml-dsa.path="{upstream}"',
        "-p", "stade-core", "--test", "bc_legacy_keys",
    ], env=env, check=True)
