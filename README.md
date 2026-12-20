# Stade Core

Stade Core is the shared cryptographic core of the Stade ecosystem: **Stade**, **Wault**, **Beemio** and **StaDesk**. It is a Rust library that provides identities, a hybrid classical and post-quantum handshake, session encryption and secure local key storage. Native bindings are available for Swift and Kotlin.

The applications build Stade Core from this repository at a fixed, verified revision. Anyone can rebuild it and check that the source matches what ships in the apps.

## Features

- **Hybrid identities.** Each identity combines Ed25519 with ML-DSA-65 (FIPS 204). Signatures are dual: both must verify.
- **Hybrid key agreement.** X25519 is combined with ML-KEM-768 (FIPS 203). A session stays protected as long as either algorithm remains secure.
- **Authenticated handshake.** A versioned initiator and responder state machine binds both identities into the transcript.
- **Session encryption.** ChaCha20-Poly1305 framing with separate sealing and opening directions.
- **Key derivation and hashing.** HKDF, HMAC, SHA-2, SHAKE, BLAKE2b-256 and Argon2id.
- **Secure storage.** Identity envelopes and an identity store. On Apple platforms keys are kept in the Keychain.
- **Memory hygiene.** Secret buffers owned by Rust are zeroized. The core crate forbids `unsafe` code.
- **Bindings.** UniFFI bindings for Swift (XCFramework for macOS, iOS and iOS Simulator) and Kotlin (JVM desktop and Android).

## Repository layout

| Path | Contents |
|---|---|
| `crates/stade-core` | Core library |
| `crates/stade-core-ffi` | UniFFI interface; static and dynamic libraries |
| `crates/stade-keychain-add` | macOS Keychain helper |
| `swift/` | Swift package and smoke tests |
| `kotlin/`, `android/` | Kotlin bindings and Android smoke app |
| `tools/` | Build, packaging and verification scripts |
| `vendor/ml-dsa-0.1.2` | Vendored RustCrypto ML-DSA (see `ML_DSA_VENDOR.md`) |
| `supply-chain/` | `cargo vet` audit records |

## Requirements

- Rust 1.98.1. `rust-toolchain.toml` selects it automatically with `rustup`.
- To build the Swift bindings: macOS with Xcode.
- To build the Kotlin bindings: JDK 17 and Python 3.10 or newer.

## Building and testing

```sh
cargo build --workspace --release --locked
cargo test --workspace --locked
```

Swift package and smoke tests:

```sh
sh tools/build-swift-package.sh
sh tools/build-swift-smoke.sh host
sh tools/build-swift-smoke.sh device
sh tools/build-swift-smoke.sh simulator
```

The Swift package is written to `target/apple/StadeCore`. It contains the XCFramework, the generated Swift sources and the license text.

Kotlin bindings and smoke test:

```sh
sh tools/build-kotlin-bindings.sh
python3 tools/run-kotlin-smoke.py
```

`JAVA_HOME` must point to a JDK 17 installation.

## Verifying a release

Each release tag records the exact source tree that the applications use. For `v27.0.0`:

```sh
git rev-parse 'v27.0.0^{commit}'   # 21da6cfe459b8dffbc21d7d9aa261036820a5a00
git rev-parse 'v27.0.0^{tree}'     # 81c49e40b64ea2940d5a33cfa760cb4e4cd9da48
```

The release page also provides:

- the complete corresponding source archive;
- the Android four-ABI supplement;
- a `SHA256SUMS` file to check both.

## Security

Please do not report security problems in public issues. Contact the Stade Development maintainers privately and include enough detail to reproduce the problem.

## License

Stade Core is licensed under the GNU General Public License v3.0 only (GPL-3.0-only); see `LICENSE`. Vendored third-party code keeps its original license and notices.
