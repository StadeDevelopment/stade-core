#![forbid(unsafe_code)]

mod beemio_identity;
pub mod compatibility;
mod error;
mod handshake;
mod id;
mod identity;
pub mod identity_envelope;
pub mod identity_store;
mod legacy;
mod primitives;
mod session;
pub mod wire;

pub use beemio_identity::BeemioIdentity;
pub use error::CoreError;
pub use handshake::{
    HandshakeOutcome, Initiator, InitiatorAwaitingReply, PROTOCOL_VERSION, Responder,
    ResponderAwaitingFinish,
};
pub use id::StaDeskId;
pub use identity::{
    DUAL_SIGNATURE_LEN, Identity, PUBLIC_IDENTITY_LEN, PublicIdentity, SigningPayload,
};
pub use legacy::{LegacyMlDsa65, LegacyMlKem768};
pub use primitives::{fill_random, random_array};
pub use session::{FRAME_OVERHEAD, SessionCipher, SessionOpener, SessionSealer};

pub fn blake2b_256(message: &[u8]) -> [u8; 32] {
    primitives::hash(&[message])
}

pub fn derive_argon2id_v19<const N: usize>(
    password: &[u8],
    salt: &[u8],
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
) -> Result<zeroize::Zeroizing<[u8; N]>, argon2::Error> {
    let params = argon2::Params::new(memory_kib, iterations, parallelism, Some(N))?;
    let mut key = zeroize::Zeroizing::new([0u8; N]);
    argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params)
        .hash_password_into(password, salt, key.as_mut_slice())?;
    Ok(key)
}

#[derive(Default)]
pub struct Blake2b256Hasher(blake2::Blake2b256);

impl Blake2b256Hasher {
    pub fn update(&mut self, message: &[u8]) {
        use blake2::Digest;
        self.0.update(message);
    }

    pub fn digest_and_reset(&mut self) -> [u8; 32] {
        use blake2::Digest;
        std::mem::take(&mut self.0).finalize().into()
    }
}
