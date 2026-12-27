//! BLS12-381 vote authentication for the two native Autobahn profiles.
//! One equal-stake committee per process. Share indices are ranks in the sorted
//! Ed25519 committee, independent of network placement or first-leader swaps.
use super::{Digest, PublicKey, Signature};
use blsttc::{
    PublicKeyG1, PublicKeySetG1, PublicKeyShareG1, SecretKeySet, SecretKeyShare, SignatureG2,
    SignatureShareG2, PK_SIZE,
};
use rand08::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::{
    collections::HashSet,
    fs::{self, OpenOptions},
    io::Write,
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering},
        Mutex, OnceLock,
    },
    time::Instant,
};

// Simple-IT Mempool links this same backend. A native primary owns one
// validator for one run. Dealer, replay and worker processes never arm it.
#[path = "../../shared/metrics/src/role_timing.rs"]
pub mod role_timing;
static ROLE_WINDOW: OnceLock<(Instant, Instant)> = OnceLock::new();

pub fn arm_roles(start: Instant, end: Instant) {
    ROLE_WINDOW
        .set((start, end))
        .expect("one trial per primary");
}

pub fn observe_role(label: &'static str, start: Instant) {
    if let Some(&(from, until)) = ROLE_WINDOW.get() {
        let now = Instant::now();
        if from <= now && now < until {
            role_timing::record(label, now.duration_since(start));
        }
    }
}

pub fn roles_json() -> String {
    serde_json::to_string(&role_timing::snapshot()).expect("serialize local timing histograms")
}

const KEY_SCHEMA: &str = "autobahn-threshold-keys-v2";
const DUAL_SCHEMA: &str = "autobahn-threshold-keys-v1";
static CONTEXT: OnceLock<Context> = OnceLock::new();

#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum Phase {
    Availability,
    Prepare,
    Fast,
    Confirm,
}

impl Phase {
    fn key(self) -> usize {
        match self {
            Self::Availability => 0,
            Self::Prepare | Self::Confirm => 1,
            Self::Fast => 2,
        }
    }
}

// A successful verification can be reused when a local aggregator clones
// votes. The marker is private, immutable and never sent or trusted on input.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Proof(Box<Payload>);

#[derive(Clone, Debug, Serialize, Deserialize)]
enum Payload {
    Share {
        phase: Phase,
        signature: SignatureShareG2,
        fast: Option<SignatureShareG2>,
        #[serde(skip)]
        verified: OnceLock<([u8; 32], PublicKey, Digest)>,
    },
    // A worker can warm this cache only on the exact, immutable proof it
    // hands back. Context and statement are rechecked at each use. No
    // verification state is accepted from the wire or an evidence journal.
    Certificate(Phase, SignatureG2, #[serde(skip)] CertificateCheck),
}

type CertificateCheck = OnceLock<([u8; 32], Digest)>;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PublicConfig {
    schema: String,
    members: Vec<String>,
    availability: String,
    quorum: String,
    fast: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PrivateConfig {
    schema: String,
    public_sha256: String,
    signer: String,
    shares: [[u8; 32]; 3],
}

struct Key {
    set: PublicKeySetG1,
    public_shares: Vec<PublicKeyShareG1>,
    secret: Option<SecretKeyShare>,
}

struct Context {
    compact: bool,
    autobahn: bool,
    members: Vec<PublicKey>,
    fingerprint: [u8; 32],
    signer: Option<PublicKey>,
    keys: [Key; 3],
    counters: [[AtomicU64; 4]; 4],
    metrics: Option<PathBuf>,
    writer: Mutex<()>,
}

fn membership(mut members: Vec<PublicKey>) -> Result<Vec<PublicKey>, String> {
    members.sort_unstable();
    if members.len() < 4 || members.windows(2).any(|w| w[0] == w[1]) {
        return Err("threshold committee requires at least four distinct members".into());
    }
    Ok(members)
}

fn authorities(members: &[PublicKey]) -> Vec<String> {
    members.iter().map(|p| hex::encode(p.0)).collect()
}

// blsttc's threshold is the polynomial degree, one less than the number
// of shares required. The three counts follow the native Committee methods.
fn counts(n: usize) -> [usize; 3] {
    [(n + 2) / 3, 2 * n / 3 + 1, n]
}

/// An independent key domain for the authenticated Simple-IT experiment.
/// Keep the historical 2f+1 key for archive compatibility. At n=50
/// new strong certificates use the n-f key (34 shares).
/// An Autobahn primary never accepts this schema, even for the same members.
const SIMPLEIT_SCHEMA: &str = "simpleit-mempool-threshold-v1";
fn required(schema: &str, n: usize) -> [usize; 3] {
    if schema == SIMPLEIT_SCHEMA {
        let f = (n - 1) / 3;
        // Match Simple-IT's native Committee::block_threshold(). At multiples
        // of three this certificate requires one more share than cut support.
        [n / 3 + 1, n - f, 2 * f + 1]
    } else {
        counts(n)
    }
}

fn create(path: &Path, bytes: &[u8]) -> Result<(), String> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .and_then(|mut file| file.write_all(bytes))
        .map_err(|err| format!("cannot create {}: {err}", path.display()))
}

/// Trusted benchmark dealer. Only the public commitments and one set of
/// independent secret evaluations per authority are persisted.
pub fn generate(dir: &Path, members: Vec<PublicKey>) -> Result<(), String> {
    dealer(dir, members, KEY_SCHEMA)
}

pub fn generate_simpleit(dir: &Path, members: Vec<PublicKey>) -> Result<(), String> {
    dealer(dir, members, SIMPLEIT_SCHEMA)
}

fn dealer(dir: &Path, members: Vec<PublicKey>, schema: &str) -> Result<(), String> {
    let members = membership(members)?;
    let sets =
        required(schema, members.len()).map(|count| SecretKeySet::random(count - 1, &mut OsRng));
    let [availability, quorum, fast] = sets
        .each_ref()
        .map(|s| hex::encode(s.public_keys().to_bytes()));
    let public = PublicConfig {
        schema: schema.into(),
        members: authorities(&members),
        availability,
        quorum,
        fast,
    };
    let bytes = serde_json::to_vec(&public).map_err(|e| e.to_string())?;
    create(&dir.join("threshold-public.json"), &bytes)?;
    let public_sha256 = hex::encode(Sha256::digest(&bytes));
    for (index, signer) in public.members.into_iter().enumerate() {
        let path = dir.join(format!("threshold-{signer}.json"));
        let record = PrivateConfig {
            schema: schema.into(),
            public_sha256: public_sha256.clone(),
            signer,
            shares: sets
                .each_ref()
                .map(|set| set.secret_key_share(index).to_bytes()),
        };
        create(
            &path,
            &serde_json::to_vec(&record).map_err(|e| e.to_string())?,
        )?;
    }
    Ok(())
}

impl Key {
    fn load(
        encoded: &str,
        count: usize,
        n: usize,
        own: Option<(usize, [u8; 32])>,
    ) -> Result<Self, String> {
        // The fork decodes complete chunks and ignores a partial last chunk.
        // Reject extra bytes and zero highest-degree commitments explicitly.
        if encoded.len() != 2 * PK_SIZE * count {
            return Err("wrong threshold public polynomial length".into());
        }
        let bytes = hex::decode(encoded).map_err(|_| "invalid threshold public encoding")?;
        let zero = PublicKeyG1::default().to_bytes();
        if bytes[..PK_SIZE] == zero || bytes[bytes.len() - PK_SIZE..] == zero {
            return Err("zero public key or reduced threshold degree".into());
        }
        let set = PublicKeySetG1::from_bytes(bytes).map_err(|_| "invalid threshold commitment")?;
        if set.threshold() + 1 != count {
            return Err("threshold degree does not match committee".into());
        }
        let public_shares: Vec<_> = (0..n).map(|i| set.public_key_share(i)).collect();
        let mut distinct = HashSet::from([zero, set.public_key().to_bytes()]);
        if public_shares
            .iter()
            .any(|key| !distinct.insert(key.to_bytes()))
        {
            return Err("invalid or repeated public share".into());
        }
        let secret = if let Some((index, bytes)) = own {
            let share = SecretKeyShare::from_bytes(bytes).map_err(|_| "invalid private share")?;
            if share.public_key_share() != public_shares[index] {
                return Err("threshold secret does not belong to signer".into());
            }
            Some(share)
        } else {
            None
        };
        Ok(Self {
            set,
            public_shares,
            secret,
        })
    }
}

impl Context {
    fn load(
        public: &Path,
        private: Option<&Path>,
        members: Vec<PublicKey>,
        signer: Option<PublicKey>,
    ) -> Result<Self, String> {
        Self::load_suite(public, private, members, signer, KEY_SCHEMA)
    }

    fn load_suite(
        public: &Path,
        private: Option<&Path>,
        members: Vec<PublicKey>,
        signer: Option<PublicKey>,
        schema: &str,
    ) -> Result<Self, String> {
        let members = membership(members)?;
        let bytes = fs::read(public).map_err(|e| e.to_string())?;
        let fingerprint: [u8; 32] = Sha256::digest(&bytes).into();
        let config: PublicConfig =
            serde_json::from_slice(&bytes).map_err(|_| "invalid public threshold record")?;
        let compact = match config.schema.as_str() {
            key if key == schema => true,
            // Historical dual-signature evidence is readable by offline
            // verifiers. Never let a live trial silently switch back to it.
            DUAL_SCHEMA if schema == KEY_SCHEMA && signer.is_none() && private.is_none() => false,
            _ => return Err("unsupported threshold key schema for this role".into()),
        };
        if config.members != authorities(&members) {
            return Err("threshold public record differs from committee".into());
        }
        let own = match (signer, private) {
            (None, None) => None,
            (Some(me), Some(path)) => {
                let index = members
                    .binary_search(&me)
                    .map_err(|_| "unknown threshold signer")?;
                let info = path.symlink_metadata().map_err(|e| e.to_string())?;
                if !info.is_file() || info.permissions().mode() & 0o077 != 0 {
                    return Err("threshold share must be a private regular file".into());
                }
                let key: PrivateConfig =
                    serde_json::from_slice(&fs::read(path).map_err(|e| e.to_string())?)
                        .map_err(|_| "invalid private threshold record")?;
                if key.schema != schema
                    || key.signer != hex::encode(me.0)
                    || key.public_sha256 != hex::encode(fingerprint)
                {
                    return Err("threshold keyset or signer mismatch".into());
                }
                Some((index, key.shares))
            }
            _ => return Err("threshold signer requires exactly one private record".into()),
        };
        let n = members.len();
        let load = |i: usize, s: &str| {
            Key::load(
                s,
                required(schema, n)[i],
                n,
                own.map(|(index, keys)| (index, keys[i])),
            )
        };
        let keys = [
            load(0, &config.availability)?,
            load(1, &config.quorum)?,
            load(2, &config.fast)?,
        ];
        if keys
            .iter()
            .map(|k| k.set.public_key().to_bytes())
            .collect::<HashSet<_>>()
            .len()
            != 3
        {
            return Err("threshold public keys must be distinct".into());
        }
        Ok(Self {
            compact,
            autobahn: schema == KEY_SCHEMA,
            members,
            fingerprint,
            keys,
            signer,
            counters: Default::default(),
            metrics: None,
            writer: Mutex::new(()),
        })
    }

    fn message(&self, phase: Phase, statement: &Digest) -> [u8; 32] {
        Sha256::new()
            .chain_update(b"Autobahn/BLS12-381/v1")
            .chain_update(self.fingerprint)
            .chain_update([phase as u8])
            .chain_update(statement.as_ref())
            .finalize()
            .into()
    }

    fn sign_one(&self, phase: Phase, statement: &Digest) -> SignatureShareG2 {
        let key = self.keys[phase.key()]
            .secret
            .as_ref()
            .expect("public-only threshold context cannot sign");
        let start = Instant::now();
        let result = key.sign_g2(self.message(phase, statement));
        Operation::Sign.observe(phase, start, true);
        self.success(phase, Operation::Sign);
        result
    }

    fn sign(&self, phase: Phase, statement: &Digest, fast: bool) -> Proof {
        Proof(Box::new(Payload::Share {
            phase,
            signature: self.sign_one(phase, statement),
            fast: (phase == Phase::Prepare && fast).then(|| self.sign_one(Phase::Fast, statement)),
            verified: OnceLock::new(),
        }))
    }

    fn verify_one(
        &self,
        index: usize,
        phase: Phase,
        statement: &Digest,
        share: &SignatureShareG2,
    ) -> bool {
        let start = Instant::now();
        let valid = self.keys[phase.key()].public_shares[index]
            .verify(share, self.message(phase, statement));
        Operation::VerifyShare.observe(phase, start, valid);
        if !valid {
            return false;
        }
        self.success(phase, Operation::VerifyShare);
        true
    }

    fn checked_share(
        &self,
        index: usize,
        phase: Phase,
        statement: &Digest,
        pair: Option<bool>,
        sig: &Signature,
    ) -> Option<SignatureShareG2> {
        if self.compact && !no_ed25519(sig) {
            return None;
        }
        let Payload::Share {
            phase: signed,
            signature,
            fast,
            verified,
        } = sig.threshold.as_ref()?.0.as_ref()
        else {
            return None;
        };
        if (fast.is_some() && *signed != Phase::Prepare)
            || pair.is_some_and(|want| want != fast.is_some())
        {
            return None;
        }
        let selected = if *signed == phase {
            *signature
        } else if phase == Phase::Fast && *signed == Phase::Prepare {
            (*fast)?
        } else {
            return None;
        };
        let identity = (self.fingerprint, self.members[index], statement.clone());
        if verified.get() != Some(&identity) {
            if !self.verify_one(index, *signed, statement, signature)
                || fast
                    .as_ref()
                    .is_some_and(|s| !self.verify_one(index, Phase::Fast, statement, s))
            {
                return None;
            }
            let _ = verified.set(identity);
        }
        Some(selected)
    }

    fn indices(&self, phase: Phase, votes: &[(PublicKey, Signature)]) -> Option<Vec<usize>> {
        if votes.len() < self.keys[phase.key()].set.threshold() + 1
            || votes.len() > self.members.len()
        {
            return None;
        }
        let mut seen = vec![false; self.members.len()];
        votes
            .iter()
            .map(|(author, _)| {
                let index = self.members.binary_search(author).ok()?;
                if std::mem::replace(&mut seen[index], true) {
                    None
                } else {
                    Some(index)
                }
            })
            .collect()
    }

    fn check_combined(&self, phase: Phase, statement: &Digest, proof: &SignatureG2) -> bool {
        let start = Instant::now();
        let valid = self.keys[phase.key()]
            .set
            .public_key()
            .verify(proof, self.message(phase, statement));
        Operation::VerifyCertificate.observe(phase, start, valid);
        if !valid {
            return false;
        }
        self.success(phase, Operation::VerifyCertificate);
        true
    }

    fn combine(
        &self,
        phase: Phase,
        statement: &Digest,
        votes: &mut Vec<(PublicKey, Signature)>,
    ) -> Result<(), String> {
        if !self.compact {
            return Err("dual-signature archives are verification-only".into());
        }
        let indices = self
            .indices(phase, votes)
            .ok_or("invalid threshold signer set")?;
        // Interpolation takes only t+1 points. Validate every included voter,
        // including surplus votes collected while waiting for the fast timer.
        let shares: Vec<_> = indices
            .into_iter()
            .zip(votes.iter())
            .map(|(i, (_, sig))| {
                self.checked_share(i, phase, statement, None, sig)
                    .map(|s| (i, s))
                    .ok_or("invalid threshold share")
            })
            .collect::<Result<_, _>>()?;
        let start = Instant::now();
        let result = self.keys[phase.key()].set.combine_g2_signatures(shares);
        Operation::Combine.observe(phase, start, result.is_ok());
        let result = result.map_err(|_| "threshold interpolation failed")?;
        // All distinct indices and every supplied share (including surplus
        // votes) were verified above. Keep the local interpolation cross-check
        // in tests and debug builds, and preserve the other protocol's policy.
        // Received proofs and offline replay always take the verification path.
        if (!self.autobahn || cfg!(any(debug_assertions, test)))
            && !self.check_combined(phase, statement, &result)
        {
            return Err("combined threshold signature failed verification".into());
        }
        // Do not retain or synthesize a signer list. A threshold signature
        // proves that its required count signed, not which members signed.
        *votes = compact_certificate(phase, result);
        self.success(phase, Operation::Combine);
        Ok(())
    }

    fn verify_certificate(
        &self,
        phase: Phase,
        statement: &Digest,
        votes: &[(PublicKey, Signature)],
    ) -> bool {
        if self.compact {
            let Some((signed, proof, checked)) = compact_parts(votes) else {
                return false;
            };
            if signed != phase {
                return false;
            }
            if !self.autobahn || self.signer.is_none() {
                return self.check_combined(phase, statement, proof);
            }
            let identity = (self.fingerprint, statement.clone());
            if checked.get() == Some(&identity) {
                return true;
            }
            if !self.check_combined(phase, statement, proof) {
                return false;
            }
            let _ = checked.set(identity);
            return true;
        }
        if self.indices(phase, votes).is_none()
            || votes[1..].iter().any(|(_, s)| s.threshold.is_some())
        {
            return false;
        }
        matches!(votes[0].1.threshold.as_ref().map(|p| p.0.as_ref()),
            Some(Payload::Certificate(signed, proof, _)) if *signed == phase && self.check_combined(phase, statement, proof))
    }
}

pub fn initialize(
    public: &Path,
    private: Option<&Path>,
    members: Vec<PublicKey>,
    me: Option<PublicKey>,
) -> Result<(), String> {
    if enabled() {
        return Err("threshold context already initialized".into());
    }
    install(Context::load(public, private, members, me)?)
}

pub fn initialize_simpleit(
    public: &Path,
    private: Option<&Path>,
    members: Vec<PublicKey>,
    me: Option<PublicKey>,
) -> Result<(), String> {
    install(Context::load_suite(
        public,
        private,
        members,
        me,
        SIMPLEIT_SCHEMA,
    )?)
}

fn install(mut context: Context) -> Result<(), String> {
    if context.signer.is_some() {
        context.metrics = std::env::var_os("DELUGI_AUTOBAHN_THRESHOLD_METRICS").map(PathBuf::from);
    }
    if let Some(path) = &context.metrics {
        context.write_metrics(path)?;
    }
    CONTEXT
        .set(context)
        .map_err(|_| "threshold context already initialized")?;
    Ok(())
}

pub fn enabled() -> bool {
    CONTEXT.get().is_some()
}

pub fn member_count() -> usize {
    context().members.len()
}

pub fn compact() -> bool {
    CONTEXT.get().is_some_and(|c| c.compact)
}

fn context() -> &'static Context {
    CONTEXT
        .get()
        .expect("threshold keys have not been initialized")
}

pub fn sign(phase: Phase, statement: &Digest, fast: bool) -> Proof {
    context().sign(phase, statement, fast)
}

pub fn verify_share(
    author: &PublicKey,
    phase: Phase,
    statement: &Digest,
    fast: bool,
    sig: &Signature,
) -> bool {
    let ctx = context();
    ctx.members
        .binary_search(author)
        .ok()
        .and_then(|index| {
            ctx.checked_share(
                index,
                phase,
                statement,
                Some(phase == Phase::Prepare && fast),
                sig,
            )
        })
        .is_some()
}

pub fn combine(
    phase: Phase,
    statement: &Digest,
    votes: &mut Vec<(PublicKey, Signature)>,
) -> Result<(), String> {
    context().combine(phase, statement, votes)
}

pub fn verify_certificate(
    phase: Phase,
    statement: &Digest,
    votes: &[(PublicKey, Signature)],
) -> bool {
    context().verify_certificate(phase, statement, votes)
}

fn no_ed25519(sig: &Signature) -> bool {
    sig.part1 == [0; 32] && sig.part2 == [0; 32]
}

fn threshold_signature(payload: Payload) -> Signature {
    Signature {
        threshold: Some(Proof(Box::new(payload))),
        ..Signature::default()
    }
}

fn compact_certificate(phase: Phase, proof: SignatureG2) -> Vec<(PublicKey, Signature)> {
    vec![(
        PublicKey::default(),
        threshold_signature(Payload::Certificate(phase, proof, OnceLock::new())),
    )]
}

fn compact_parts(
    votes: &[(PublicKey, Signature)],
) -> Option<(Phase, &SignatureG2, &CertificateCheck)> {
    let [(sentinel, sig)] = votes else {
        return None;
    };
    if *sentinel != PublicKey::default() || !no_ed25519(sig) {
        return None;
    }
    match sig.threshold.as_ref()?.0.as_ref() {
        Payload::Certificate(phase, proof, checked) => Some((*phase, proof, checked)),
        _ => None,
    }
}

/// Claimed phase only. Call verify_certificate with the expected phase and
/// complete statement before treating this metadata as authenticated.
pub fn certificate_phase(votes: &[(PublicKey, Signature)]) -> Option<Phase> {
    compact_parts(votes).map(|(phase, _, _)| phase)
}

/// Guaranteed lower bound for a verified compact proof, exact vector length
/// for the original Ed25519 and archived dual-signature formats.
pub fn certificate_count(votes: &[(PublicKey, Signature)]) -> usize {
    if compact() {
        certificate_phase(votes).map_or(0, |phase| context().keys[phase.key()].set.threshold() + 1)
    } else {
        votes.len()
    }
}

// Bincode's default enum discriminant is four bytes. Use an explicit u8 tag
// and identical ordered tuple framing for all compact encodings. No variable
// length field or per-voter data occurs in the certificate encoding.
fn tag(phase: Phase) -> u8 {
    phase as u8 + 1
}

pub(super) fn serialize_signature<S: serde::Serializer>(
    sig: &Signature,
    s: S,
) -> Result<S::Ok, S::Error> {
    match sig.threshold.as_ref().map(|p| p.0.as_ref()) {
        None => (0u8, (&sig.part1, &sig.part2)).serialize(s),
        Some(Payload::Share {
            phase,
            signature,
            fast: None,
            ..
        }) if no_ed25519(sig) => (tag(*phase), signature).serialize(s),
        Some(Payload::Share {
            phase: Phase::Prepare,
            signature,
            fast: Some(fast),
            ..
        }) if no_ed25519(sig) => (5u8, (signature, fast)).serialize(s),
        _ => Err(serde::ser::Error::custom("invalid or mixed compact vote")),
    }
}

struct WireVisitor {
    certificate: bool,
}

impl<'de> serde::de::Visitor<'de> for WireVisitor {
    type Value = Option<Signature>;

    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("compact Autobahn signature tag and payload")
    }

    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        use serde::de::Error;
        fn read<'de, T: Deserialize<'de>, A: serde::de::SeqAccess<'de>>(
            seq: &mut A,
        ) -> Result<T, A::Error> {
            seq.next_element()?
                .ok_or_else(|| A::Error::custom("missing compact signature field"))
        }
        let kind: u8 = read(&mut seq)?;
        let phase = match kind {
            0 if self.certificate => {
                let (): () = read(&mut seq)?;
                return Ok(None);
            }
            0 => {
                let (part1, part2) = read(&mut seq)?;
                return Ok(Some(Signature {
                    part1,
                    part2,
                    threshold: None,
                }));
            }
            1 => Phase::Availability,
            2 => Phase::Prepare,
            3 => Phase::Fast,
            4 => Phase::Confirm,
            5 if !self.certificate => Phase::Prepare,
            _ => return Err(A::Error::custom("unknown compact signature tag")),
        };
        let payload = if self.certificate {
            Payload::Certificate(phase, read(&mut seq)?, OnceLock::new())
        } else {
            let (signature, fast) = if kind == 5 {
                let (quorum, fast) = read(&mut seq)?;
                (quorum, Some(fast))
            } else {
                (read(&mut seq)?, None)
            };
            Payload::Share {
                phase,
                signature,
                fast,
                verified: OnceLock::new(),
            }
        };
        Ok(Some(threshold_signature(payload)))
    }
}

pub(super) fn deserialize_signature<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Signature, D::Error> {
    d.deserialize_tuple(2, WireVisitor { certificate: false })?
        .ok_or_else(|| serde::de::Error::custom("missing compact signature"))
}

/// Serde adapter for both Certificate.votes and QC.votes. The empty encoding
/// is reserved for the protocol's genesis and empty placeholders. It never
/// passes the threshold verifier.
pub mod votes {
    use super::*;

    pub fn serialize<S: serde::Serializer>(
        votes: &[(PublicKey, Signature)],
        s: S,
    ) -> Result<S::Ok, S::Error> {
        if !compact() {
            return votes.serialize(s);
        }
        if votes.is_empty() {
            return (0u8, ()).serialize(s);
        }
        let (phase, proof, _) = compact_parts(votes).ok_or_else(|| {
            <S::Error as serde::ser::Error>::custom("expected one combined threshold proof")
        })?;
        (tag(phase), proof).serialize(s)
    }

    pub fn deserialize<'de, D: serde::Deserializer<'de>>(
        d: D,
    ) -> Result<Vec<(PublicKey, Signature)>, D::Error> {
        if !compact() {
            return Vec::deserialize(d);
        }
        let decoded = d.deserialize_tuple(2, WireVisitor { certificate: true })?;
        Ok(decoded
            .into_iter()
            .map(|sig| (PublicKey::default(), sig))
            .collect())
    }
}

enum Operation {
    Sign,
    VerifyShare,
    Combine,
    VerifyCertificate,
}

impl Operation {
    // Count actual primitive calls only. A cached share or a duplicate
    // rejected before interpolation performs no new BLS work. Keep the
    // interpolation interval separate from proof verification.
    fn observe(self, phase: Phase, start: Instant, ok: bool) {
        // Resolve names at compile time. The signing path cannot reject.
        macro_rules! label {
            ($prefix:literal) => {
                match (self, ok) {
                    (Self::Sign, _) => concat!($prefix, "_sign"),
                    (Self::VerifyShare, true) => concat!($prefix, "_verify_share"),
                    (Self::VerifyShare, false) => concat!($prefix, "_verify_share_rejected"),
                    (Self::Combine, true) => concat!($prefix, "_combine"),
                    (Self::Combine, false) => concat!($prefix, "_combine_rejected"),
                    (Self::VerifyCertificate, true) => concat!($prefix, "_verify_certificate"),
                    (Self::VerifyCertificate, false) => {
                        concat!($prefix, "_verify_certificate_rejected")
                    }
                }
            };
        }
        let name = match phase {
            Phase::Availability => label!("availability"),
            Phase::Prepare => label!("prepare"),
            Phase::Fast => label!("fast"),
            Phase::Confirm => label!("confirm"),
        };
        observe_role(name, start);
    }
}

impl Context {
    // Publish the first successful call in every category, then at powers of
    // two. Counters are exact in memory, snapshots are cumulative lower bounds.
    fn success(&self, phase: Phase, operation: Operation) {
        let count =
            self.counters[phase as usize][operation as usize].fetch_add(1, Ordering::Relaxed) + 1;
        if count.is_power_of_two() {
            if let Some(path) = &self.metrics {
                if let Err(error) = self.write_metrics(path) {
                    eprintln!("threshold metrics write failed: {error}");
                }
            }
        }
    }

    fn write_metrics(&self, path: &Path) -> Result<(), String> {
        let _guard = self
            .writer
            .lock()
            .map_err(|_| "threshold metrics writer unavailable")?;
        let row = |phase: Phase| {
            let values = self.counters[phase as usize]
                .each_ref()
                .map(|value| value.load(Ordering::Relaxed));
            serde_json::json!({"sign":values[0], "verify_share":values[1], "combine":values[2], "verify_certificate":values[3]})
        };
        let data = serde_json::json!({
            "schema":"autobahn-threshold-v1", "public_sha256":hex::encode(self.fingerprint),
            "signer":self.signer.map(|author| hex::encode(author.0)),
            "phases":{"availability":row(Phase::Availability), "prepare":row(Phase::Prepare),
                      "fast":row(Phase::Fast), "confirm":row(Phase::Confirm)}
        });
        let temporary = path.with_extension(format!("{}.partial", std::process::id()));
        create(
            &temporary,
            &serde_json::to_vec(&data).map_err(|e| e.to_string())?,
        )?;
        fs::rename(temporary, path).map_err(|e| e.to_string())
    }
}

pub fn write_metrics(path: &Path) -> Result<(), String> {
    context().write_metrics(path)
}

#[cfg(test)]
mod tests {
    use super::Phase::*;
    use super::*;
    use tempfile::tempdir;

    fn committee() -> Vec<PublicKey> {
        (1..=4).rev().map(|index| PublicKey([index; 32])).collect()
    }

    fn private(dir: &Path, me: PublicKey) -> PathBuf {
        dir.join(format!("threshold-{}.json", hex::encode(me.0)))
    }

    fn dealer(dir: &Path, members: &[PublicKey]) -> PathBuf {
        generate(dir, members.to_vec()).unwrap();
        dir.join("threshold-public.json")
    }

    fn primary(public: &Path, members: &[PublicKey], me: PublicKey) -> Context {
        let path = private(public.parent().unwrap(), me);
        Context::load(public, Some(&path), members.to_vec(), Some(me)).unwrap()
    }

    #[test]
    fn primitive_histograms_count_executed_operations_once() {
        // One process-wide observer is shared by a primary's workers. Keep
        // concurrent dealer and negative tests out of this snapshot.
        const CHILD: &str = "THRESHOLD_HISTOGRAM_TEST_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let child = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "threshold::tests::primitive_histograms_count_executed_operations_once",
                ])
                .env(CHILD, "1")
                .output()
                .unwrap();
            assert!(
                child.status.success()
                    && String::from_utf8_lossy(&child.stdout).contains("1 passed"),
                "{:?}", child
            );
            return;
        }

        let dir = tempdir().unwrap();
        let members = committee();
        let public = dealer(dir.path(), &members);
        let verifier = Context::load(&public, None, members.clone(), None).unwrap();
        let holders: Vec<_> = members
            .iter()
            .map(|m| primary(&public, &members, *m))
            .collect();
        let digest = Digest([15; 32]);
        let wrong = Digest([16; 32]);
        holders[0].sign(Availability, &digest, false);
        assert!(role_timing::snapshot().is_empty());
        let now = Instant::now();
        arm_roles(now, now + std::time::Duration::from_secs(60));

        for phase in [Availability, Prepare, Confirm] {
            let fast = phase == Prepare;
            let mut votes: Vec<_> = holders
                .iter()
                .map(|holder| {
                    (
                        holder.signer.unwrap(),
                        Signature {
                            threshold: Some(holder.sign(phase, &digest, fast)),
                            ..Default::default()
                        },
                    )
                })
                .collect();
            let index = verifier.members.binary_search(&votes[0].0).unwrap();
            assert!(verifier
                .checked_share(index, phase, &wrong, Some(fast), &votes[0].1)
                .is_none());
            // Preverify all shares. Reusing markers during combine must not
            // produce new samples, even on cloned, paired Prepare/Fast votes.
            for (author, vote) in &votes {
                let index = verifier.members.binary_search(author).unwrap();
                assert!(verifier
                    .checked_share(index, phase, &digest, Some(fast), vote)
                    .is_some());
            }
            assert!(verifier
                .combine(phase, &digest, &mut votes[..1].to_vec())
                .is_err());
            if fast {
                let mut all = votes.clone();
                verifier.combine(Fast, &digest, &mut all).unwrap();
                assert!(verifier.verify_certificate(Fast, &digest, &all));
                assert!(!verifier.verify_certificate(Fast, &wrong, &all));
            }
            verifier.combine(phase, &digest, &mut votes).unwrap();
            assert!(verifier.verify_certificate(phase, &digest, &votes));
            assert!(!verifier.verify_certificate(phase, &wrong, &votes));
        }
        let hist = role_timing::snapshot();
        for name in ["availability", "prepare", "fast", "confirm"] {
            assert_eq!(hist[&format!("{name}_sign")][0], 4);
            assert_eq!(hist[&format!("{name}_verify_share")][0], 4);
            if name != "fast" {
                assert_eq!(hist[&format!("{name}_verify_share_rejected")][0], 1);
            } else {
                assert!(!hist.contains_key("fast_verify_share_rejected"));
            }
            assert_eq!(hist[&format!("{name}_combine")][0], 1);
            assert!(!hist.contains_key(&format!("{name}_combine_rejected")));
            assert_eq!(hist[&format!("{name}_verify_certificate")][0], 2);
            assert_eq!(hist[&format!("{name}_verify_certificate_rejected")][0], 1);
        }
    }

    #[test]
    fn independent_simpleit_keys_reject_undersized_or_cross_domain_votes() {
        check_simpleit_thresholds(committee(), 2, 3);
        // n=6, f=1. Two authenticated votes support a cut, but only three
        // form a remote lane certificate. Local advancement requires five.
        let six = (1..=6).map(|i| PublicKey([i; 32])).collect();
        check_simpleit_thresholds(six, 3, 5);
    }

    fn check_simpleit_thresholds(members: Vec<PublicKey>, availability: usize, quorum: usize) {
        let dir = tempdir().unwrap();
        generate_simpleit(dir.path(), members.clone()).unwrap();
        let public = dir.path().join("threshold-public.json");
        assert!(Context::load(&public, None, members.clone(), None).is_err());
        let verifier =
            Context::load_suite(&public, None, members.clone(), None, SIMPLEIT_SCHEMA).unwrap();
        let holders: Vec<_> = members
            .iter()
            .map(|me| {
                Context::load_suite(
                    &public,
                    Some(&private(dir.path(), *me)),
                    members.clone(),
                    Some(*me),
                    SIMPLEIT_SCHEMA,
                )
                .unwrap()
            })
            .collect();
        let digest = Digest([48; 32]);
        for (phase, minimum) in [
            (Availability, availability),
            (Prepare, quorum),
            (Confirm, quorum),
        ] {
            let mut votes: Vec<_> = holders
                .iter()
                .take(minimum)
                .map(|holder| {
                    (
                        holder.signer.unwrap(),
                        Signature {
                            threshold: Some(holder.sign(phase, &digest, false)),
                            ..Default::default()
                        },
                    )
                })
                .collect();
            assert!(verifier
                .combine(phase, &digest, &mut votes[..minimum - 1].to_vec())
                .is_err());
            let mut duplicate = votes.clone();
            duplicate[1] = duplicate[0].clone();
            assert!(verifier.combine(phase, &digest, &mut duplicate).is_err());
            verifier.combine(phase, &digest, &mut votes).unwrap();
            assert!(verifier.verify_certificate(phase, &digest, &votes));
            assert!(!verifier.verify_certificate(phase, &Digest([47; 32]), &votes));
            let other = if phase == Prepare { Confirm } else { Prepare };
            assert!(!verifier.verify_certificate(other, &digest, &votes));
        }
    }

    #[test]
    fn dealer_binds_identity_degree_and_secret_to_committee() {
        assert_eq!(counts(4), [2, 3, 4]);
        assert_eq!(counts(10), [4, 7, 10]);
        assert_eq!(counts(50), [17, 34, 50]);
        assert_eq!(required(SIMPLEIT_SCHEMA, 50), [17, 34, 33]);
        let directory = tempdir().unwrap();
        let dir = directory.path();
        let members = committee();
        let public = dealer(dir, &members);
        assert_eq!(fs::read_dir(dir).unwrap().count(), 5);
        assert!(generate(dir, members.clone()).is_err());
        let mut wrong = members.clone();
        wrong[0] = wrong[1];
        assert!(membership(wrong.clone()).is_err());
        wrong[0] = PublicKey([12; 32]);
        assert!(Context::load(&public, None, wrong, None).is_err());
        let own = private(dir, members[0]);
        assert_eq!(own.metadata().unwrap().permissions().mode() & 0o777, 0o600);
        assert!(Context::load(&public, Some(&own), members.clone(), Some(members[1])).is_err());
        assert!(Context::load(&public, Some(&own), members.clone(), None).is_err());
        assert!(Context::load(&public, None, members.clone(), Some(members[0])).is_err());

        let other = private(dir, members[1]);
        let mut swapped: PrivateConfig = serde_json::from_slice(&fs::read(other).unwrap()).unwrap();
        swapped.signer = hex::encode(members[0].0);
        fs::write(&own, serde_json::to_vec(&swapped).unwrap()).unwrap();
        assert!(Context::load(&public, Some(&own), members.clone(), Some(members[0])).is_err());

        let mut malformed: PublicConfig =
            serde_json::from_slice(&fs::read(&public).unwrap()).unwrap();
        malformed.fast = malformed.quorum.clone();
        fs::write(&public, serde_json::to_vec(&malformed).unwrap()).unwrap();
        assert!(Context::load(&public, None, members, None).is_err());
    }

    #[test]
    fn phase_thresholds_and_transcript_are_enforced() {
        let directory = tempdir().unwrap();
        let other = tempdir().unwrap();
        let members = committee();
        let public = dealer(directory.path(), &members);
        let second = dealer(other.path(), &members);
        let mut verifier = Context::load(&public, None, members.clone(), None).unwrap();
        let unrelated = Context::load(&second, None, members.clone(), None).unwrap();
        let path = directory.path().join("metrics.json");
        verifier.metrics = Some(path.clone());
        let holders: Vec<_> = members
            .iter()
            .map(|m| primary(&public, &members, *m))
            .collect();
        let statement = Digest([11; 32]);
        let wrong = Digest([12; 32]);
        for phase in [Availability, Prepare, Fast, Confirm] {
            let required = counts(members.len())[phase.key()];
            let mut votes: Vec<_> = holders
                .iter()
                .map(|holder| {
                    let signed = if phase == Fast { Prepare } else { phase };
                    let proof = holder.sign(signed, &statement, phase == Fast);
                    (
                        holder.signer.unwrap(),
                        Signature {
                            threshold: Some(proof),
                            ..Default::default()
                        },
                    )
                })
                .collect();
            let mut insufficient = votes[..required - 1].to_vec();
            assert!(verifier
                .combine(phase, &statement, &mut insufficient)
                .is_err());
            let mut duplicate = votes.clone();
            duplicate[1] = duplicate[0].clone();
            assert!(verifier.combine(phase, &statement, &mut duplicate).is_err());
            let mut invalid = votes.clone();
            // The last entry is surplus for q and f+1. It must still be checked.
            invalid[3].1.threshold = invalid[1].1.threshold.clone();
            assert!(verifier.combine(phase, &statement, &mut invalid).is_err());
            let mut malformed = votes.clone();
            malformed[0].1.threshold = None;
            assert!(verifier.combine(phase, &statement, &mut malformed).is_err());
            if phase == Fast {
                let mut slow = votes[..3].to_vec();
                verifier.combine(Prepare, &statement, &mut slow).unwrap();
                assert!(verifier.verify_certificate(Prepare, &statement, &slow));
                assert!(!verifier.verify_certificate(Fast, &statement, &slow));
            }
            votes.truncate(required);
            let mut copy = votes.clone();
            verifier.combine(phase, &statement, &mut votes).unwrap();
            assert_eq!(votes.len(), 1);
            assert_eq!(certificate_phase(&votes), Some(phase));
            assert!(verifier.verify_certificate(phase, &statement, &votes));
            assert!(!verifier.verify_certificate(phase, &wrong, &votes));
            assert!(!verifier.verify_certificate(phase, &statement, &[]));
            assert!(!unrelated.verify_certificate(phase, &statement, &votes));
            let other_phase = if phase == Prepare { Confirm } else { Prepare };
            assert!(!verifier.verify_certificate(other_phase, &statement, &votes));
            assert!(verifier.combine(other_phase, &wrong, &mut copy).is_err());
            let mut swapped = votes.clone();
            swapped[0].0 = members[1];
            assert!(!verifier.verify_certificate(phase, &statement, &swapped));
            votes.push(copy[0].clone());
            assert!(!verifier.verify_certificate(phase, &statement, &votes));
            let snapshot: serde_json::Value =
                serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
            let name = ["availability", "prepare", "fast", "confirm"][phase as usize];
            assert!(snapshot["phases"][name]["combine"].as_u64().unwrap() > 0);
            assert!(
                snapshot["phases"][name]["verify_certificate"]
                    .as_u64()
                    .unwrap()
                    > 0
            );
        }
    }

    #[test]
    fn archived_dual_schema_is_verification_only() {
        let directory = tempdir().unwrap();
        let members = committee();
        let public = dealer(directory.path(), &members);
        let own = private(directory.path(), members[0]);
        let mut config: PublicConfig = serde_json::from_slice(&fs::read(&public).unwrap()).unwrap();
        config.schema = DUAL_SCHEMA.into();
        fs::write(&public, serde_json::to_vec(&config).unwrap()).unwrap();
        let mut key: PrivateConfig = serde_json::from_slice(&fs::read(&own).unwrap()).unwrap();
        key.schema = DUAL_SCHEMA.into();
        key.public_sha256 = hex::encode(Sha256::digest(&fs::read(&public).unwrap()));
        fs::write(&own, serde_json::to_vec(&key).unwrap()).unwrap();
        let verifier = Context::load(&public, None, members.clone(), None).unwrap();
        assert!(!verifier.compact);
        assert!(Context::load(&public, Some(&own), members.clone(), Some(members[0])).is_err());
    }

    #[derive(Serialize, Deserialize)]
    struct CertificateWire(#[serde(with = "super::votes")] Vec<(PublicKey, Signature)>);

    // This is the only test that installs a process-wide context. All other
    // tests use independent contexts and do not depend on the wire layout.
    #[test]
    fn compact_wire_excludes_ed_votes_and_per_voter_certificate_data() {
        let (author, secret) = super::super::generate_production_keypair();
        let statement = Digest([41; 32]);
        let ed = Signature::new(&statement, &secret);
        let legacy = bincode::serialize(&ed).unwrap();
        assert_eq!(legacy, ed.flatten());
        let raw_votes = vec![(author, ed.clone())];
        assert_eq!(
            bincode::serialize(&CertificateWire(raw_votes.clone())).unwrap(),
            bincode::serialize(&raw_votes).unwrap()
        );
        let old: Signature = bincode::deserialize(&legacy).unwrap();
        assert!(old.threshold.is_none() && old.verify(&statement, &author).is_ok());
        let directory = tempdir().unwrap();
        let mut members = committee();
        members[0] = author;
        let public = dealer(directory.path(), &members);
        let key = private(directory.path(), author);
        initialize(&public, Some(&key), members.clone(), Some(author)).unwrap();
        assert!(enabled() && compact());
        let envelope = bincode::serialize(&ed).unwrap();
        assert_eq!(envelope[0], 0);
        assert_eq!(&envelope[1..], &legacy);
        assert!(bincode::deserialize::<Signature>(&envelope)
            .unwrap()
            .verify(&statement, &author)
            .is_ok());
        assert_eq!(
            bincode::serialize(&CertificateWire(vec![])).unwrap(),
            vec![0]
        );
        assert!(bincode::deserialize::<CertificateWire>(&[0])
            .unwrap()
            .0
            .is_empty());
        assert!(bincode::serialize(&CertificateWire(raw_votes)).is_err());
        let mut sig = Signature::default();
        sig.threshold = Some(sign(Prepare, &statement, true));
        let mut mixed = ed;
        mixed.threshold = sig.threshold.clone();
        assert!(bincode::serialize(&mixed).is_err());
        assert!(!verify_share(&author, Prepare, &statement, true, &mixed));
        assert!(verify_share(&author, Prepare, &statement, true, &sig));
        assert!(!verify_share(&author, Confirm, &statement, true, &sig));
        assert!(!verify_share(&author, Prepare, &statement, false, &sig));
        assert!(!verify_share(
            &author,
            Prepare,
            &Digest::default(),
            true,
            &sig
        ));
        assert!(!verify_share(&members[1], Prepare, &statement, true, &sig));
        let bytes = bincode::serialize(&sig).unwrap();
        assert_eq!((bytes[0], bytes.len()), (5, 193));
        assert!(bincode::deserialize::<Signature>(&bytes[..97]).is_err());
        assert!(bincode::deserialize::<CertificateWire>(&bytes).is_err());
        let single = Signature {
            threshold: Some(sign(Confirm, &statement, false)),
            ..Default::default()
        };
        let wire = bincode::serialize(&single).unwrap();
        assert_eq!((wire[0], wire.len()), (4, 97));
        assert!(verify_share(
            &author,
            Confirm,
            &statement,
            false,
            &bincode::deserialize(&wire).unwrap()
        ));
        // A share is a valid curve point, but it is not a combined proof.
        let forged = bincode::deserialize::<CertificateWire>(&wire).unwrap();
        assert!(!verify_certificate(Confirm, &statement, &forged.0));
        let decoded: Signature = bincode::deserialize(&bytes).unwrap();
        assert!(matches!(decoded.threshold.as_ref().unwrap().0.as_ref(),
            Payload::Share { verified, .. } if verified.get().is_none()));
        assert!(verify_share(&author, Prepare, &statement, true, &decoded));
        assert!(decoded.verify(&statement, &author).is_err());
        let mut votes = vec![(author, decoded)];
        for &id in &members[1..] {
            let mut vote = Signature::default();
            vote.threshold = Some(primary(&public, &members, id).sign(Prepare, &statement, true));
            votes.push((id, vote));
        }
        let mut slow = votes[..3].to_vec();
        combine(Prepare, &statement, &mut slow).unwrap();
        assert_eq!(certificate_count(&slow), 3);
        let mut quorum = bincode::serialize(&CertificateWire(slow)).unwrap();
        assert_eq!((quorum[0], quorum.len()), (2, 97));
        // Prepare and Confirm use one public key but independent transcripts.
        quorum[0] = 4;
        let forged = bincode::deserialize::<CertificateWire>(&quorum).unwrap();
        assert!(!verify_certificate(Confirm, &statement, &forged.0));
        combine(Fast, &statement, &mut votes).unwrap();
        let mut encoded = bincode::serialize(&CertificateWire(votes)).unwrap();
        assert_eq!((encoded[0], encoded.len()), (3, 97));
        let CertificateWire(certificate) = bincode::deserialize(&encoded).unwrap();
        assert_eq!(certificate_phase(&certificate), Some(Fast));
        assert_eq!(certificate_count(&certificate), 4);
        assert!(compact_parts(&certificate).unwrap().2.get().is_none());
        assert!(verify_certificate(Fast, &statement, &certificate));
        assert!(compact_parts(&certificate).unwrap().2.get().is_some());
        assert!(verify_certificate(Fast, &statement, &certificate));
        assert!(!verify_certificate(Fast, &Digest::default(), &certificate));
        assert!(!verify_certificate(Prepare, &statement, &certificate));
        let cached = bincode::serialize(&CertificateWire(certificate.clone())).unwrap();
        assert_eq!(cached, encoded);
        let CertificateWire(received) = bincode::deserialize(&cached).unwrap();
        assert!(compact_parts(&received).unwrap().2.get().is_none());
        assert!(verify_certificate(Fast, &statement, &received));
        assert!(bincode::serialize(&certificate[0].1).is_err());
        encoded[0] = 4;
        let forged = bincode::deserialize::<CertificateWire>(&encoded).unwrap();
        assert!(!verify_certificate(Confirm, &statement, &forged.0));
        encoded[0] = 255;
        assert!(bincode::deserialize::<CertificateWire>(&encoded).is_err());
        assert!(bincode::deserialize::<Signature>(&encoded).is_err());
        let metrics = directory.path().join("snapshot.json");
        write_metrics(&metrics).unwrap();
        let snapshot: serde_json::Value =
            serde_json::from_slice(&fs::read(metrics).unwrap()).unwrap();
        assert_eq!(snapshot["signer"], hex::encode(author.0));
        assert_eq!(
            snapshot["public_sha256"],
            hex::encode(Sha256::digest(&fs::read(public).unwrap()))
        );
        assert_eq!(snapshot["phases"]["fast"]["sign"], 1);
        assert_eq!(snapshot["phases"]["fast"]["combine"], 1);
    }
}
