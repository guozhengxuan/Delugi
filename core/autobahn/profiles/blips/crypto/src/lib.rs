// Copyright(C) Facebook, Inc. and its affiliates.
use ed25519_dalek as dalek;
use ed25519_dalek::ed25519;
use ed25519_dalek::Signer as _;
use rand::rngs::OsRng;
use rand::{CryptoRng, RngCore};
use serde::{de, ser, Deserialize, Serialize};
use std::array::TryFromSliceError;
use std::convert::{TryFrom, TryInto};
use std::fmt;
use tokio::sync::mpsc::{channel, Sender};
use tokio::sync::oneshot;

#[cfg(test)]
#[path = "tests/crypto_tests.rs"]
pub mod crypto_tests;

pub type CryptoError = ed25519::Error;

/// Represents a hash digest (32 bytes).
#[derive(Hash, PartialEq, Default, Eq, Clone, Deserialize, Serialize, Ord, PartialOrd)]
pub struct Digest(pub [u8; 32]);

impl Digest {
    pub fn to_vec(&self) -> Vec<u8> {
        self.0.to_vec()
    }

    pub fn size(&self) -> usize {
        self.0.len()
    }
}

impl fmt::Debug for Digest {
    fn fmt(&self, f: &mut fmt::Formatter) -> Result<(), fmt::Error> {
        write!(f, "{}", base64::encode(&self.0))
    }
}

impl fmt::Display for Digest {
    fn fmt(&self, f: &mut fmt::Formatter) -> Result<(), fmt::Error> {
        write!(f, "{}", base64::encode(&self.0).get(0..16).unwrap())
    }
}

impl AsRef<[u8]> for Digest {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl TryFrom<&[u8]> for Digest {
    type Error = TryFromSliceError;
    fn try_from(item: &[u8]) -> Result<Self, Self::Error> {
        Ok(Digest(item.try_into()?))
    }
}

/// This trait is implemented by all messages that can be hashed.
pub trait Hash {
    fn digest(&self) -> Digest;
}

/// Represents a public key (in bytes).
#[derive(Copy, Clone, Eq, PartialEq, Hash, Ord, PartialOrd, Default)]
pub struct PublicKey(pub [u8; 32]);

impl PublicKey {
    pub fn encode_base64(&self) -> String {
        base64::encode(&self.0[..])
    }

    pub fn decode_base64(s: &str) -> Result<Self, base64::DecodeError> {
        let bytes = base64::decode(s)?;
        let array = bytes[..32]
            .try_into()
            .map_err(|_| base64::DecodeError::InvalidLength)?;
        Ok(Self(array))
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter) -> Result<(), fmt::Error> {
        write!(f, "{}", self.encode_base64())
    }
}

impl fmt::Display for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter) -> Result<(), fmt::Error> {
        write!(f, "{}", self.encode_base64().get(0..16).unwrap())
    }
}

impl Serialize for PublicKey {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: ser::Serializer,
    {
        serializer.serialize_str(&self.encode_base64())
    }
}

impl<'de> Deserialize<'de> for PublicKey {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: de::Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        let value = Self::decode_base64(&s).map_err(|e| de::Error::custom(e.to_string()))?;
        Ok(value)
    }
}

impl AsRef<[u8]> for PublicKey {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

/// Represents a secret key (in bytes).
pub struct SecretKey([u8; 64]);

impl SecretKey {
    pub fn encode_base64(&self) -> String {
        base64::encode(&self.0[..])
    }

    pub fn decode_base64(s: &str) -> Result<Self, base64::DecodeError> {
        let bytes = base64::decode(s)?;
        let array = bytes[..64]
            .try_into()
            .map_err(|_| base64::DecodeError::InvalidLength)?;
        Ok(Self(array))
    }
}

impl Serialize for SecretKey {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: ser::Serializer,
    {
        serializer.serialize_str(&self.encode_base64())
    }
}

impl<'de> Deserialize<'de> for SecretKey {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: de::Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        let value = Self::decode_base64(&s).map_err(|e| de::Error::custom(e.to_string()))?;
        Ok(value)
    }
}

impl Drop for SecretKey {
    fn drop(&mut self) {
        self.0.iter_mut().for_each(|x| *x = 0);
    }
}

pub fn generate_production_keypair() -> (PublicKey, SecretKey) {
    generate_keypair(&mut OsRng)
}

pub fn generate_keypair<R>(csprng: &mut R) -> (PublicKey, SecretKey)
where
    R: CryptoRng + RngCore,
{
    let keypair = dalek::Keypair::generate(csprng);
    let public = PublicKey(keypair.public.to_bytes());
    let secret = SecretKey(keypair.to_bytes());
    (public, secret)
}

#[path = "../../../../threshold.rs"]
pub mod threshold;

/// In compact mode a signature is either Ed25519 or BLS. Older dual-signature
/// archives carry both, and unmodified native runs carry only Ed25519.
#[derive(Clone, Default, Debug)]
pub struct Signature {
    part1: [u8; 32],
    part2: [u8; 32],
    pub threshold: Option<threshold::Proof>,
}

// Bincode encodes structs positionally. Even an empty Option would change the
// native wire format, so select the whole layout before processing any traffic.
impl Serialize for Signature {
    fn serialize<S: ser::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        if threshold::compact() {
            return threshold::serialize_signature(self, serializer);
        }
        let enabled = threshold::enabled();
        let mut wire = serializer.serialize_struct("Signature", if enabled { 3 } else { 2 })?;
        wire.serialize_field("part1", &self.part1)?;
        wire.serialize_field("part2", &self.part2)?;
        if enabled {
            wire.serialize_field("threshold", &self.threshold)?;
        } else if self.threshold.is_some() {
            return Err(ser::Error::custom("threshold proof without initialized keys"));
        }
        wire.end()
    }
}

impl<'de> Deserialize<'de> for Signature {
    fn deserialize<D: de::Deserializer<'de>>(decoder: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Original {
            part1: [u8; 32],
            part2: [u8; 32],
        }
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Extended {
            part1: [u8; 32],
            part2: [u8; 32],
            threshold: Option<threshold::Proof>,
        }
        if threshold::compact() {
            threshold::deserialize_signature(decoder)
        } else if threshold::enabled() {
            let Extended { part1, part2, threshold } = Extended::deserialize(decoder)?;
            Ok(Self { part1, part2, threshold })
        } else {
            let Original { part1, part2 } = Original::deserialize(decoder)?;
            Ok(Self { part1, part2, threshold: None })
        }
    }
}

impl Signature {
    pub fn new(digest: &Digest, secret: &SecretKey) -> Self {
        let _cpu = benchmark_cpu::begin(0);
        let keypair = dalek::Keypair::from_bytes(&secret.0).expect("Unable to load secret key");
        let sig = keypair.sign(&digest.0).to_bytes();
        let part1 = sig[..32].try_into().expect("Unexpected signature length");
        let part2 = sig[32..64].try_into().expect("Unexpected signature length");
        Signature { part1, part2, threshold: None }
    }

    fn flatten(&self) -> [u8; 64] {
        [self.part1, self.part2]
            .concat()
            .try_into()
            .expect("Unexpected signature length")
    }

    fn ed25519(&self) -> Result<dalek::Signature, CryptoError> {
        if self.threshold.is_some() && threshold::compact() {
            return Err(CryptoError::new());
        }
        ed25519::signature::Signature::from_bytes(&self.flatten())
    }

    pub fn verify(&self, digest: &Digest, public_key: &PublicKey) -> Result<(), CryptoError> {
        let _cpu = benchmark_cpu::begin(1);
        let signature = self.ed25519()?;
        let key = dalek::PublicKey::from_bytes(&public_key.0)?;
        key.verify_strict(&digest.0, &signature)
    }

    pub fn verify_batch<'a, I>(digest: &Digest, votes: I) -> Result<(), CryptoError>
    where
        I: IntoIterator<Item = &'a (PublicKey, Signature)>,
    {
        let _cpu = benchmark_cpu::begin(2);
        let mut messages: Vec<&[u8]> = Vec::new();
        let mut signatures: Vec<dalek::Signature> = Vec::new();
        let mut keys: Vec<dalek::PublicKey> = Vec::new();
        for (key, sig) in votes.into_iter() {
            messages.push(&digest.0[..]);
            signatures.push(sig.ed25519()?);
            keys.push(dalek::PublicKey::from_bytes(&key.0)?);
        }
        dalek::verify_batch(&messages[..], &signatures[..], &keys[..])
    }

    pub fn verify_batch_multi<'a, I>(digests: &Vec<Digest>, votes: I) -> Result<(), CryptoError>
    where
        I: IntoIterator<Item = &'a (PublicKey, Signature)>,
    {
        let _cpu = benchmark_cpu::begin(3);
        let mut messages: Vec<&[u8]> = Vec::new();
        let mut signatures: Vec<dalek::Signature> = Vec::new();
        let mut keys: Vec<dalek::PublicKey> = Vec::new();
        for (i, (key, sig)) in votes.into_iter().enumerate() {
            messages.push(&digests[i].0[..]);
            signatures.push(sig.ed25519()?);
            keys.push(dalek::PublicKey::from_bytes(&key.0)?);
        }
        dalek::verify_batch(&messages[..], &signatures[..], &keys[..])
    }
}

/// This service holds the node's private key. It takes digests as input and returns a signature
/// over the digest (through a oneshot channel).
#[derive(Clone)]
pub struct SignatureService {
    channel: Sender<(Digest, oneshot::Sender<Signature>)>,
}

impl SignatureService {
    pub fn new(secret: SecretKey) -> Self {
        let (tx, mut rx): (Sender<(_, oneshot::Sender<_>)>, _) = channel(100);
        tokio::spawn(async move {
            while let Some((digest, sender)) = rx.recv().await {
                let signature = Signature::new(&digest, &secret);
                let _ = sender.send(signature);
            }
        });
        Self { channel: tx }
    }

    pub async fn request_signature(&mut self, digest: Digest) -> Signature {
        let (sender, receiver): (oneshot::Sender<_>, oneshot::Receiver<_>) = oneshot::channel();
        if let Err(e) = self.channel.send((digest, sender)).await {
            panic!("Failed to send message Signature Service: {}", e);
        }
        receiver
            .await
            .expect("Failed to receive signature from Signature Service")
    }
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
