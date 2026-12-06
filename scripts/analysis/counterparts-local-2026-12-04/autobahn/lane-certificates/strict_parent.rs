//! Independent read-only admission audit over typed native commit transcripts.
use anyhow::{ensure, Context, Result};
use bincode::Options;
use config::{Committee, Import};
use crypto::{Digest, Hash, PublicKey};
use primary::messages::{ConsensusMessage, Header, Vote};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::{fs, path::PathBuf};

fn main() -> Result<()> {
    let mut args = std::env::args_os().skip(1);
    let path = PathBuf::from(args.next().context("committee")?);
    let dir = PathBuf::from(args.next().context("proofs")?);
    ensure!(args.next().is_none(), "unexpected argument");
    let committee = Committee::import(path.to_str().context("committee path")?)?;
    let mut frontier: HashMap<PublicKey, (u64, Digest)> = Header::genesis_headers(&committee)
        .into_iter().map(|(pk, h)| (pk, (0, h.digest()))).collect();
    let mut paths = BTreeMap::new();
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        if path.extension().and_then(|x|x.to_str()) != Some("bin") { continue }
        let s: u64 = path.file_stem().and_then(|x|x.to_str()).and_then(|s|s.strip_prefix("slot-"))
            .context("invalid slot filename")?.parse()?;
        ensure!(paths.insert(s,path).is_none(),"duplicate slot");
    }
    let mut histogram: BTreeMap<(usize,u32),usize> = BTreeMap::new();
    let mut signed_votes = 0;
    let mut successors = 0;
    let mut genesis = 0;
    let mut slots = 0;
    for (slot,path) in paths {
        slots += 1;
        ensure!(slot==slots,"slot gap");
        let raw=fs::read(path)?;
        let (m,mut headers): (ConsensusMessage,Vec<Header>) = bincode::DefaultOptions::new()
            .with_fixint_encoding().with_limit(raw.len() as u64).reject_trailing_bytes().deserialize(&raw)?;
        ensure!(matches!(m, ConsensusMessage::Commit{slot:s,..} if s==slot), "commit record type or slot mismatch");
        headers.sort_by(|a,b|(a.height,a.author,&a.id).cmp(&(b.height,b.author,&b.id)));
        for h in headers {
            let (height,id)=frontier.get_mut(&h.author).context("nonmember header")?;
            let c=&h.parent_cert;
            let succ=height.checked_add(1).context("height overflow")?;
            ensure!(h.height==succ,"slot {slot}: lane height {}, expected {succ}",h.height);
            ensure!(c.author==h.author && c.height==*height && c.header_digest==*id,
                "slot {slot} height {}: predecessor identity/height/digest mismatch",h.height);
            h.verify(&committee).map_err(|e|anyhow::anyhow!("slot {slot}: invalid header: {e}"))?;
            if *height==0 {
                ensure!(c.votes.is_empty(),"nonempty native genesis certificate");
                genesis+=1;
            } else {
                let mut used=HashSet::new();
                let mut weight=0u32;
                for (signer,sig) in &c.votes {
                    ensure!(used.insert(*signer),"slot {slot}: duplicate lane signer");
                    let stake=committee.stake(signer);
                    ensure!(stake>0,"slot {slot}: unregistered lane signer");
                    // Native Vote::digest is SHA512(header_id || height_le)[..32].
                    // Vote::verify authenticates that digest with the actual lane voter.
                    let vote=Vote {id:c.header_digest.clone(),height:c.height,origin:c.author,
                        author:*signer,signature:sig.clone(),consensus_votes:Vec::new()};
                    vote.verify(&committee).map_err(|e|anyhow::anyhow!("slot {slot}: invalid lane vote: {e}"))?;
                    weight=weight.checked_add(stake).context("stake overflow")?;
                    signed_votes+=1;
                }
                ensure!(weight>=committee.validity_threshold(),
                    "slot {slot} height {}: lane certificate weight {weight} below {}",h.height,committee.validity_threshold());
                *histogram.entry((used.len(),weight)).or_default()+=1;
                successors+=1;
            }
            *height=h.height; *id=h.id;
        }
    }
    println!("slots {slots}\ngenesis {genesis}\nnon_genesis {successors}\nsigned_votes {signed_votes}\nvalidity_threshold {}\nconsensus_threshold {}",committee.validity_threshold(),committee.quorum_threshold());
    for ((n,w),count) in histogram {
        println!("lane_certificate {n} {w} {count}");
    }
    Ok(())
}
