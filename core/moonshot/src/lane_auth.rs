//! Simple-IT lane authentication, with the same dealer, statements, wire
//! format, share checks and group checks as core/simple-it/threshold/auth.rs.
//! One key set per process. The Moonshot orderer retains its own signatures.

use bls::{
    threshold::{self as t, Phase},
    Digest, PublicKey, Signature,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::{
    fs,
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
};

type Member = [u8; 32];

fn committee(members: &[Member]) -> Result<Vec<PublicKey>, String> {
    // For these sizes the 2f+1 selection and n-f advancement keys coincide.
    // Other sizes require the third, distinct Simple-IT phase.
    if !(4..=50).contains(&members.len()) || members.len() % 3 != 1 {
        return Err("Moonshot threshold lanes require n = 3f+1, 4 <= n <= 49".into());
    }
    Ok(members.iter().copied().map(PublicKey).collect())
}

/// The backend names each private file threshold-<hex public key>.json
/// and indexes the polynomial by sorted public key, independent of node ID.
pub(crate) fn generate(dir: &Path, members: &[Member]) -> Result<(), String> {
    t::generate_simpleit(dir, committee(members)?)
}

pub(crate) fn initialize(
    public: &Path,
    private: Option<&Path>,
    members: &[Member],
    signer: Option<u32>,
) -> Result<(), String> {
    let me = signer
        .map(|i| {
            members
                .get(i as usize)
                .copied()
                .map(PublicKey)
                .ok_or("invalid lane signer")
        })
        .transpose()?;
    t::initialize_simpleit(public, private, committee(members)?, me)
}

fn statement(origin: Member, height: u64, id: [u8; 32]) -> Digest {
    let mut h = Sha256::new();
    h.update(b"simpleit-mempool/threshold/v1");
    h.update([0u8]); // lane, distinct from cut and DECIDE
    h.update(height.to_le_bytes());
    h.update(id);
    h.update(origin);
    Digest(h.finalize().into())
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct Ballot(Signature, Signature);

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct Cert(#[serde(with = "t::votes")] Vec<(PublicKey, Signature)>);

pub(crate) fn sign(origin: Member, height: u64, id: [u8; 32]) -> Ballot {
    let digest = statement(origin, height, id);
    let share = |phase| {
        let mut sig = Signature::default();
        sig.threshold = Some(t::sign(phase, &digest, false));
        sig
    };
    Ballot(share(Phase::Availability), share(Phase::Prepare))
}

fn valid(vote: &Ballot, author: &PublicKey, digest: &Digest) -> bool {
    t::verify_share(author, Phase::Availability, digest, false, &vote.0)
        && t::verify_share(author, Phase::Prepare, digest, false, &vote.1)
}

pub(crate) fn verify(
    vote: &Ballot,
    author: Member,
    origin: Member,
    height: u64,
    id: [u8; 32],
) -> bool {
    valid(vote, &PublicKey(author), &statement(origin, height, id))
}

fn phase(strong: bool) -> Phase {
    if strong {
        Phase::Prepare
    } else {
        Phase::Availability
    }
}

pub(crate) fn combine(
    votes: &[(Member, Ballot)],
    origin: Member,
    height: u64,
    id: [u8; 32],
    strong: bool,
) -> Result<Cert, String> {
    let digest = statement(origin, height, id);
    let mut proof = Vec::with_capacity(votes.len());
    for (author, ballot) in votes {
        let who = PublicKey(*author);
        // Reuses only locally verified (key set, voter, digest) markers.
        // The compact wire decoder always constructs a fresh empty marker.
        if !valid(ballot, &who, &digest) {
            return Err("invalid Simple-IT lane ballot".into());
        }
        let sig = if strong { &ballot.1 } else { &ballot.0 };
        proof.push((who, sig.clone()));
    }
    // Includes the distinct-signer, threshold and final group checks.
    t::combine(phase(strong), &digest, &mut proof)?;
    Ok(Cert(proof))
}

pub(crate) fn check(cert: &Cert, origin: Member, height: u64, id: [u8; 32], strong: bool) -> bool {
    t::verify_certificate(phase(strong), &statement(origin, height, id), &cert.0)
}

fn scratch_dir() -> Result<PathBuf, String> {
    let mut token = [0; 16];
    getrandom::getrandom(&mut token).map_err(|e| e.to_string())?;
    let dir = std::env::temp_dir().join(format!(
        "moonshot-lanes-{}",
        crate::types::hex_encode(&token)
    ));
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&dir)
        .map_err(|e| e.to_string())?;
    Ok(dir)
}

/// Use the backend's final snapshot, not the periodic lower bounds or a
/// count of function calls (verified ballots can be checked again for free).
pub(crate) fn metrics() -> serde_json::Value {
    let dir = scratch_dir().expect("create private lane metrics directory");
    let path = dir.join("metrics.json");
    let snapshot = t::write_metrics(&path)
        .and_then(|()| fs::read(&path).map_err(|e| e.to_string()))
        .and_then(|bytes| serde_json::from_slice(&bytes).map_err(|e| e.to_string()));
    let _ = fs::remove_file(path);
    let _ = fs::remove_dir(dir);
    snapshot.expect("collect Simple-IT threshold operation counters")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    // Use child processes even for the verifier so the singleton context
    // cannot affect any other unit test or expose another signer's share.
    #[test]
    fn lane_proofs() {
        let members = [[4; 32], [2; 32], [3; 32], [1; 32]];
        let origin = members[0];
        let id = [9; 32];
        const TEST_DIR: &str = "DELUGI_MOONSHOT_LANE_TEST_DIR";
        const TEST_ROLE: &str = "DELUGI_MOONSHOT_LANE_TEST_ROLE";
        let Some(path) = std::env::var_os(TEST_DIR) else {
            let dir = scratch_dir().unwrap();
            assert!(generate(&dir, &[[1; 32]; 5]).is_err());
            generate(&dir, &members).unwrap();
            for role in 0..=3 {
                let status = Command::new(std::env::current_exe().unwrap())
                    .args(["--exact", "lane_auth::tests::lane_proofs"])
                    .env(TEST_DIR, &dir)
                    .env(TEST_ROLE, role.to_string())
                    .env_remove("DELUGI_AUTOBAHN_THRESHOLD_METRICS")
                    .status()
                    .unwrap();
                assert!(status.success());
            }
            assert!(dir.join("verified").is_file());
            fs::remove_dir_all(dir).unwrap();
            return;
        };
        let dir = PathBuf::from(path);
        let public = dir.join("threshold-public.json");
        let role = std::env::var(TEST_ROLE).unwrap().parse::<usize>().unwrap();
        if role < 3 {
            let private = dir.join(format!(
                "threshold-{}.json",
                crate::types::hex_encode(&members[role])
            ));
            assert!(initialize(&public, Some(&private), &members, Some(3)).is_err());
            initialize(&public, Some(&private), &members, Some(role as u32)).unwrap();
            let ballot = sign(origin, 1, id);
            assert!(verify(&ballot, members[role], origin, 1, id));
            let bytes = bincode::serialize(&ballot).unwrap();
            fs::write(dir.join(format!("vote-{role}")), bytes).unwrap();
            return;
        }
        initialize(&public, None, &members, None).unwrap();
        let mut votes = Vec::new();
        for (i, who) in members[..3].iter().enumerate() {
            let bytes = fs::read(dir.join(format!("vote-{i}"))).unwrap();
            let ballot: Ballot = bincode::deserialize(&bytes).unwrap();
            assert!(verify(&ballot, *who, origin, 1, id));
            votes.push((*who, ballot));
        }
        let weak = combine(&votes[..2], origin, 1, id, false).unwrap();
        assert!(check(&weak, origin, 1, id, false));
        assert!(!check(&weak, origin, 1, id, true));
        assert!(combine(&votes[..2], origin, 1, id, true).is_err());
        let strong = combine(&votes, origin, 1, id, true).unwrap();
        let cert: Cert = bincode::deserialize(&bincode::serialize(&strong).unwrap()).unwrap();
        assert!(check(&cert, origin, 1, id, true));
        assert!(!check(&cert, origin, 2, id, true));
        assert!(!check(&cert, members[1], 1, id, true));
        assert!(!check(&cert, origin, 1, [8; 32], true));
        assert!(!verify(&votes[0].1, members[1], origin, 1, id));
        votes[2] = votes[0].clone();
        assert!(combine(&votes, origin, 1, id, true).is_err());
        let counts = metrics();
        for phase in ["availability", "prepare"] {
            let row = &counts["phases"][phase];
            assert_eq!(row["verify_share"], 3);
            assert_eq!(row["combine"], 1);
            assert_eq!(row["verify_certificate"], 2);
        }
        fs::write(dir.join("verified"), []).unwrap();
    }
}
