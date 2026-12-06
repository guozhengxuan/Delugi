// Copyright (c) Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

use std::fmt;

use digest::Digest;
#[cfg(not(all(test, feature = "mock-unit-crypto")))]
use ed25519_consensus::Signature;
use rand::{rngs::StdRng, SeedableRng};
use serde::{de, Deserialize, Deserializer, Serialize, Serializer};
use zeroize::Zeroize;

#[cfg(not(all(test, feature = "mock-unit-crypto")))]
use crate::types::Vote;
use crate::{
    serde::{ByteRepr, BytesVisitor},
    types::{
        AuthorityIndex,
        BaseStatement,
        BlockReference,
        EpochStatus,
        RoundNumber,
        StatementBlock,
        TimestampNs,
    },
};

pub const SIGNATURE_SIZE: usize = 64;
pub const BLOCK_DIGEST_SIZE: usize = 32;

#[derive(Clone, Copy, Eq, Ord, PartialOrd, PartialEq, Default, Hash)]
pub struct BlockDigest([u8; BLOCK_DIGEST_SIZE]);

#[derive(Clone, Eq, PartialEq, Serialize, Deserialize, Debug)]
pub struct PublicKey(ed25519_consensus::VerificationKey);

#[derive(Clone, Copy, Eq, Ord, PartialOrd, PartialEq, Hash)]
pub struct SignatureBytes([u8; SIGNATURE_SIZE]);

// Box ensures value is not copied in memory when Signer itself is moved around for better security
#[derive(Serialize, Deserialize)]
pub struct Signer(Box<ed25519_consensus::SigningKey>);

#[cfg(not(all(test, feature = "mock-unit-crypto")))]
type BlockHasher = blake2::Blake2b<digest::consts::U32>;

impl BlockDigest {
    pub const fn from_bytes(bytes: [u8; BLOCK_DIGEST_SIZE]) -> Self {
        Self(bytes)
    }

    pub const fn to_bytes(&self) -> [u8; BLOCK_DIGEST_SIZE] {
        self.0
    }

    #[cfg(not(all(test, feature = "mock-unit-crypto")))]
    pub fn new(
        authority: AuthorityIndex,
        round: RoundNumber,
        includes: &[BlockReference],
        statements: &[BaseStatement],
        meta_creation_time_ns: TimestampNs,
        epoch_marker: EpochStatus,
        signature: &SignatureBytes,
    ) -> Self {
        let mut hasher = BlockHasher::default();
        Self::digest_without_signature(
            &mut hasher,
            authority,
            round,
            includes,
            statements,
            meta_creation_time_ns,
            epoch_marker,
        );
        hasher.update(signature);
        Self(hasher.finalize().into())
    }

    #[cfg(all(test, feature = "mock-unit-crypto"))]
    pub fn new(
        _authority: AuthorityIndex,
        _round: RoundNumber,
        _includes: &[BlockReference],
        _statements: &[BaseStatement],
        _meta_creation_time_ns: TimestampNs,
        _epoch_marker: EpochStatus,
        _signature: &SignatureBytes,
    ) -> Self {
        Default::default()
    }

    /// There is a bit of a complexity around what is considered block digest and what is being signed
    ///
    /// * Block signature covers all the fields in the block, except for signature and reference.digest
    /// * Block digest(e.g. block.reference.digest) covers all the above **and** block signature
    ///
    /// This is not very beautiful, but it allows to optimize block synchronization,
    /// by skipping signature verification for all the descendants of the certified block.
    #[cfg(not(all(test, feature = "mock-unit-crypto")))]
    fn digest_without_signature(
        hasher: &mut BlockHasher,
        authority: AuthorityIndex,
        round: RoundNumber,
        includes: &[BlockReference],
        statements: &[BaseStatement],
        meta_creation_time_ns: TimestampNs,
        epoch_marker: EpochStatus,
    ) {
        authority.crypto_hash(hasher);
        round.crypto_hash(hasher);
        for include in includes {
            include.crypto_hash(hasher);
        }
        for statement in statements {
            match statement {
                BaseStatement::Share(tx) => {
                    [0].crypto_hash(hasher);
                    tx.crypto_hash(hasher);
                }
                BaseStatement::Vote(id, Vote::Accept) => {
                    [1].crypto_hash(hasher);
                    id.crypto_hash(hasher);
                }
                BaseStatement::Vote(id, Vote::Reject(None)) => {
                    [2].crypto_hash(hasher);
                    id.crypto_hash(hasher);
                }
                BaseStatement::Vote(id, Vote::Reject(Some(other))) => {
                    [3].crypto_hash(hasher);
                    id.crypto_hash(hasher);
                    other.crypto_hash(hasher);
                }
                BaseStatement::VoteRange(range) => {
                    [4].crypto_hash(hasher);
                    range.crypto_hash(hasher);
                }
            }
        }
        meta_creation_time_ns.crypto_hash(hasher);
        epoch_marker.crypto_hash(hasher);
    }
}

pub trait AsBytes {
    // This is pretty much same as AsRef<[u8]>
    //
    // We need this separate trait because we want to impl CryptoHash
    // for primitive types(u64, etc) and types like XxxDigest that implement AsRef<[u8]>.
    //
    // Rust unfortunately does not allow to impl trait for AsRef<[u8]> and primitive types like u64.
    //
    // While AsRef<[u8]> is not implemented for u64, it seem to be reserved in compiler,
    // so `impl CryptoHash for u64` and `impl<T: AsRef<[u8]>> CryptoHash for T` collide.
    fn as_bytes(&self) -> &[u8];
}

impl<const N: usize> AsBytes for [u8; N] {
    fn as_bytes(&self) -> &[u8] {
        self
    }
}

pub trait CryptoHash {
    fn crypto_hash(&self, state: &mut impl Digest);
}

impl CryptoHash for u64 {
    fn crypto_hash(&self, state: &mut impl Digest) {
        state.update(self.to_be_bytes());
    }
}

impl CryptoHash for u128 {
    fn crypto_hash(&self, state: &mut impl Digest) {
        state.update(self.to_be_bytes());
    }
}

impl<T: AsBytes> CryptoHash for T {
    fn crypto_hash(&self, state: &mut impl Digest) {
        state.update(self.as_bytes());
    }
}

impl PublicKey {
    pub fn try_from_bytes(bytes: [u8; 32]) -> Result<Self, ed25519_consensus::Error> {
        ed25519_consensus::VerificationKey::try_from(bytes).map(Self)
    }

    pub fn to_bytes(&self) -> [u8; 32] {
        self.0.to_bytes()
    }

    pub fn verify_message(
        &self,
        message: &[u8],
        signature: &[u8; SIGNATURE_SIZE],
    ) -> Result<(), ed25519_consensus::Error> {
        let sig = ed25519_consensus::Signature::from(*signature);
        self.0.verify(&sig, message)
    }

    #[cfg(not(all(test, feature = "mock-unit-crypto")))]
    pub fn verify_block(&self, block: &StatementBlock) -> Result<(), ed25519_consensus::Error> {
        let _cpu = benchmark_cpu::begin(1);
        let signature = Signature::from(block.signature().0);
        let mut hasher = BlockHasher::default();
        BlockDigest::digest_without_signature(
            &mut hasher,
            block.author(),
            block.round(),
            block.includes(),
            block.statements(),
            block.meta_creation_time_ns(),
            block.epoch_changed(),
        );
        let digest: [u8; BLOCK_DIGEST_SIZE] = hasher.finalize().into();
        self.0.verify(&signature, digest.as_ref())
    }

    #[cfg(all(test, feature = "mock-unit-crypto"))]
    pub fn verify_block(&self, _block: &StatementBlock) -> Result<(), ed25519_consensus::Error> {
        Ok(())
    }
}

impl Signer {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(Box::new(ed25519_consensus::SigningKey::from(bytes)))
    }

    pub fn to_bytes(&self) -> [u8; 32] {
        self.0.to_bytes()
    }

    pub fn clone_signer(&self) -> Self {
        Self::from_bytes(self.to_bytes())
    }

    pub fn sign_message(&self, message: &[u8]) -> [u8; SIGNATURE_SIZE] {
        self.0.sign(message).to_bytes()
    }

    pub fn new_for_test(n: usize) -> Vec<Self> {
        let mut rng = StdRng::seed_from_u64(0);
        (0..n)
            .map(|_| Self(Box::new(ed25519_consensus::SigningKey::new(&mut rng))))
            .collect()
    }

    #[cfg(not(all(test, feature = "mock-unit-crypto")))]
    pub fn sign_block(
        &self,
        authority: AuthorityIndex,
        round: RoundNumber,
        includes: &[BlockReference],
        statements: &[BaseStatement],
        meta_creation_time_ns: TimestampNs,
        epoch_marker: EpochStatus,
    ) -> SignatureBytes {
        let _cpu = benchmark_cpu::begin(0);
        let mut hasher = BlockHasher::default();
        BlockDigest::digest_without_signature(
            &mut hasher,
            authority,
            round,
            includes,
            statements,
            meta_creation_time_ns,
            epoch_marker,
        );
        let digest: [u8; BLOCK_DIGEST_SIZE] = hasher.finalize().into();
        let signature = self.0.sign(digest.as_ref());
        SignatureBytes(signature.to_bytes())
    }

    #[cfg(all(test, feature = "mock-unit-crypto"))]
    pub fn sign_block(
        &self,
        _authority: AuthorityIndex,
        _round: RoundNumber,
        _includes: &[BlockReference],
        _statements: &[BaseStatement],
        _meta_creation_time_ns: TimestampNs,
        _epoch_marker: EpochStatus,
    ) -> SignatureBytes {
        Default::default()
    }

    pub fn public_key(&self) -> PublicKey {
        PublicKey(self.0.verification_key())
    }
}

impl AsRef<[u8]> for BlockDigest {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl AsRef<[u8]> for SignatureBytes {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl AsBytes for BlockDigest {
    fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl AsBytes for SignatureBytes {
    fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for BlockDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "@{}", hex::encode(self.0))
    }
}

impl fmt::Display for BlockDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "@{}", hex::encode(&self.0[..4]))
    }
}

impl fmt::Debug for Signer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Signer(public_key={:?})", self.public_key())
    }
}

impl fmt::Display for Signer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Signer(public_key={:?})", self.public_key())
    }
}

impl SignatureBytes {
    pub const fn from_bytes(bytes: [u8; SIGNATURE_SIZE]) -> Self {
        Self(bytes)
    }

    pub const fn to_bytes(&self) -> [u8; SIGNATURE_SIZE] {
        self.0
    }
}

impl Default for SignatureBytes {
    fn default() -> Self {
        Self([0u8; 64])
    }
}

impl ByteRepr for SignatureBytes {
    fn try_copy_from_slice<E: de::Error>(v: &[u8]) -> Result<Self, E> {
        if v.len() != SIGNATURE_SIZE {
            return Err(E::custom(format!("Invalid signature length: {}", v.len())));
        }
        let mut inner = [0u8; SIGNATURE_SIZE];
        inner.copy_from_slice(v);
        Ok(Self(inner))
    }
}

impl Serialize for SignatureBytes {
    #[inline]
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(&self.0)
    }
}

impl<'de> Deserialize<'de> for SignatureBytes {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_bytes(BytesVisitor::new())
    }
}

impl ByteRepr for BlockDigest {
    fn try_copy_from_slice<E: de::Error>(v: &[u8]) -> Result<Self, E> {
        if v.len() != BLOCK_DIGEST_SIZE {
            return Err(E::custom(format!(
                "Invalid block digest length: {}",
                v.len()
            )));
        }
        let mut inner = [0u8; BLOCK_DIGEST_SIZE];
        inner.copy_from_slice(v);
        Ok(Self(inner))
    }
}

impl Serialize for BlockDigest {
    #[inline]
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(&self.0)
    }
}

impl<'de> Deserialize<'de> for BlockDigest {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_bytes(BytesVisitor::new())
    }
}

impl Drop for Signer {
    fn drop(&mut self) {
        self.0.zeroize()
    }
}

pub fn dummy_signer() -> Signer {
    Signer(Box::new(ed25519_consensus::SigningKey::from([0u8; 32])))
}

pub fn dummy_public_key() -> PublicKey {
    dummy_signer().public_key()
}

pub mod benchmark_cpu {
// Copied verbatim into each instrumented native crypto module. Disabled unless
// BENCHMARK_CPU_PATH is set. Synchronous guards never cross an await point.
use std::{fs, io::Write, os::raw::{c_int, c_long}, path::PathBuf,
    sync::{OnceLock, atomic::{AtomicU64, Ordering}}, time::Duration};

#[repr(C)] struct Timespec { tv_sec: c_long, tv_nsec: c_long }
extern "C" { fn clock_gettime(id: c_int, time: *mut Timespec) -> c_int; }
#[cfg(target_os = "linux")] const THREAD_CLOCK: c_int = 3;
#[cfg(target_os = "macos")] const THREAD_CLOCK: c_int = 16;
#[cfg(target_os = "linux")] const MONOTONIC_CLOCK: c_int = 1;
#[cfg(target_os = "macos")] const MONOTONIC_CLOCK: c_int = 6;
fn clock(id: c_int) -> u64 {
    let mut ts = Timespec { tv_sec: 0, tv_nsec: 0 };
    assert_eq!(unsafe { clock_gettime(id, &mut ts) }, 0, "benchmark CPU clock unavailable");
    ts.tv_sec as u64 * 1_000_000_000 + ts.tv_nsec as u64
}
static COUNT: [AtomicU64; 4] = [AtomicU64::new(0),AtomicU64::new(0),AtomicU64::new(0),AtomicU64::new(0)];
static CPU: [AtomicU64; 4] = [AtomicU64::new(0),AtomicU64::new(0),AtomicU64::new(0),AtomicU64::new(0)];
static CONFIG: OnceLock<Option<PathBuf>> = OnceLock::new();

fn enabled() -> bool {
    CONFIG.get_or_init(|| {
        let path = std::env::var_os("BENCHMARK_CPU_PATH").map(PathBuf::from)?;
        let output = path.clone();
        std::thread::Builder::new().name("native-crypto-observer".into()).spawn(move || loop {
            let names = ["ordinary_sign", "ordinary_verify", "ordinary_verify_batch", "ordinary_verify_batch_multi"];
            let fields: Vec<String> = names.iter().enumerate().map(|(i,name)| format!(
                "\"{}\":{{\"calls\":{},\"thread_cpu_ns\":{}}}", name,
                COUNT[i].load(Ordering::Relaxed), CPU[i].load(Ordering::Relaxed))).collect();
            let row = format!("{{\"schema\":1,\"monotonic_ns\":{},\"scope\":\"native synchronous ordinary protocol authentication; hashing and input decoding included; elapsed thread CPU, not wall time; failed attempts charged\",\"operations\":{{{}}}}}\n", clock(MONOTONIC_CLOCK), fields.join(","));
            let temporary = output.with_extension("tmp");
            let mut file = fs::File::create(&temporary).expect("create native CPU snapshot");
            file.write_all(row.as_bytes()).expect("write native CPU snapshot");
            fs::rename(temporary, &output).expect("publish native CPU snapshot");
            std::thread::sleep(Duration::from_millis(20));
        }).expect("start native crypto observer");
        Some(path)
    }).is_some()
}

pub struct Guard { kind: usize, start_ns: u64 }
pub fn begin(kind: usize) -> Option<Guard> {
    if enabled() { Some(Guard { kind, start_ns: clock(THREAD_CLOCK) }) } else { None }
}
impl Drop for Guard {
    fn drop(&mut self) {
        CPU[self.kind].fetch_add(clock(THREAD_CLOCK).saturating_sub(self.start_ns), Ordering::Relaxed);
        COUNT[self.kind].fetch_add(1, Ordering::Relaxed);
    }
}

}
