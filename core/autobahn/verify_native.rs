//! Project native typed commit evidence after signature, phase, and lane-ancestry verification.
use anyhow::{ensure, Context, Result};
use bincode::Options;
use config::{Committee, Import};
use crypto::{Digest, Hash, PublicKey};
use primary::messages::{ConsensusMessage, Header, QC};
use std::{
    collections::{BTreeMap, HashMap},
    fs,
    io::{self, BufWriter, Write},
    path::PathBuf,
};

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn main() -> Result<()> {
    let mut args = std::env::args_os().skip(1);
    let committee_path = args.next().context("expected committee path")?;
    let directory = PathBuf::from(args.next().context("expected slot proof directory")?);
    let project_cuts = match args.next() {
        None => false,
        Some(option) if option == "--project-cuts" => true,
        Some(_) => anyhow::bail!("unexpected argument"),
    };
    ensure!(args.next().is_none(), "unexpected arguments");
    let committee = Committee::import(committee_path.to_str().context("invalid committee path")?)?;
    ensure!(!committee.authorities.is_empty(), "empty native committee");
    if let Some(public) = std::env::var_os("DELUGI_AUTOBAHN_THRESHOLD_PUBLIC") {
        ensure!(
            committee.authorities.values().all(|a| a.stake == 1),
            "threshold mode requires unit stakes"
        );
        crypto::threshold::initialize(
            std::path::Path::new(&public),
            None,
            committee.authorities.keys().copied().collect(),
            None,
        )
        .map_err(anyhow::Error::msg)?;
    }
    let mut slots = BTreeMap::new();
    let entries = fs::read_dir(&directory)
        .context("missing or unreadable native slot proofs at observer freeze")?;
    for file in entries {
        let file = file?;
        let name = file.file_name();
        let name = name.to_str().context("invalid slot filename")?;
        if name.ends_with(".partial") {
            continue;
        }
        let slot: u64 = name
            .strip_prefix("slot-")
            .and_then(|s| s.strip_suffix(".bin"))
            .context("unexpected slot proof directory entry")?
            .parse()?;
        ensure!(
            name == format!("slot-{slot}.bin")
                && file.file_type()?.is_file()
                && slots.insert(slot, file.path()).is_none(),
            "invalid or duplicate slot proof"
        );
    }
    ensure!(!slots.is_empty(), "missing typed slot proofs");
    let mut frontier: HashMap<PublicKey, (u64, Digest)> = Header::genesis_headers(&committee)
        .into_iter()
        .map(|(k, h)| (k, (0, h.digest())))
        .collect();
    let mut historical: HashMap<(PublicKey, u64), Digest> = frontier
        .iter()
        .map(|(k, (h, id))| ((*k, *h), id.clone()))
        .collect();
    let mut out = BufWriter::new(io::stdout().lock());
    for (index, (slot, file)) in slots.into_iter().enumerate() {
        ensure!(slot == index as u64 + 1, "gapped committed slots");
        let raw = fs::read(file)?;
        let (message, mut headers): (ConsensusMessage, Vec<Header>) =
            bincode::DefaultOptions::new()
                .with_fixint_encoding()
                .with_limit(raw.len() as u64)
                .reject_trailing_bytes()
                .deserialize(&raw)?;
        if crypto::threshold::enabled() {
            ensure!(
                primary::messages::verify_commit(&message, &committee),
                "invalid native threshold commit or lane tip map"
            );
        }
        let cut = if project_cuts {
            Some(
                message
                    .committed_cut_fingerprint()
                    .context("expected a native commit")?,
            )
        } else {
            None
        };
        let (view, qc, tips) = match message {
            ConsensusMessage::Commit {
                slot: signed_slot,
                view,
                qc,
                proposals,
            } if slot == signed_slot => (view, qc, proposals),
            _ => anyhow::bail!("expected a matching native commit"),
        };
        ensure!(!qc.votes.is_empty(), "empty commit QC");
        let prepare = ConsensusMessage::Prepare {
            slot,
            view,
            tc: None,
            qc_ticket: None,
            proposals: HashMap::new(),
        }
        .digest();
        let fast = qc.is_fast_commit(&committee);
        let expected = if fast {
            prepare
        } else {
            ConsensusMessage::Confirm {
                slot,
                view,
                qc: QC {
                    id: prepare,
                    votes: Vec::new(),
                },
                proposals: HashMap::new(),
            }
            .digest()
        };
        ensure!(qc.id == expected, "commit phase or QC digest mismatch");
        // Threshold verification above requires the entire signed lane cut.
        if !crypto::threshold::enabled() {
            qc.verify(&committee)
                .map_err(|e| anyhow::anyhow!("invalid native QC: {e}"))?;
        }
        let previous = frontier.clone();
        headers.sort_by(|a, b| (a.height, a.author, &a.id).cmp(&(b.height, b.author, &b.id)));
        for h in &headers {
            h.verify(&committee)
                .map_err(|e| anyhow::anyhow!("invalid native header: {e}"))?;
            let (height, predecessor) =
                frontier.get_mut(&h.author).context("unknown lane author")?;
            ensure!(
                h.height > *height && h.parent_cert.header_digest == *predecessor,
                "incomplete lane ancestry or duplicate header"
            );
            let tip = tips
                .get(&h.author)
                .context("header from lane outside native cut")?;
            ensure!(h.height <= tip.height, "header beyond native cut");
            historical.insert((h.author, h.height), h.id.clone());
            *height = h.height;
            *predecessor = h.id.clone();
        }
        for (pk, tip) in &tips {
            let previous_height = previous.get(pk).context("unknown proposal author")?.0;
            ensure!(
                historical.get(&(*pk, tip.height)) == Some(&tip.header_digest),
                "native cut missing its signed lane tip"
            );
            if tip.height > previous_height {
                ensure!(
                    frontier[pk] == (tip.height, tip.header_digest.clone()),
                    "incomplete new lane tip"
                );
            }
        }
        for h in headers {
            let batches: Vec<String> = h.payload.keys().map(|id| hex(id.as_ref())).collect();
            writeln!(
                out,
                "H {slot} {} {} {} {} {}",
                h.height,
                hex(h.author.as_ref()),
                hex(h.id.as_ref()),
                hex(h.parent_cert.header_digest.as_ref()),
                batches.join(",")
            )?;
        }
        // A cut includes old tips and empty lanes that the list of newly
        // materialized headers alone cannot reconstruct.
        if let Some(cut) = cut {
            writeln!(out, "C {slot} {}", hex(cut.as_ref()))?;
        }
        let signers = if crypto::threshold::compact() {
            "threshold".to_owned()
        } else {
            let mut names: Vec<_> = qc.votes.iter().map(|(p, _)| hex(p.as_ref())).collect();
            names.sort();
            names.join(",")
        };
        writeln!(
            out,
            "S {slot} {view} {} {}",
            if fast { "fast" } else { "slow" },
            signers
        )?;
    }
    out.flush()?;
    Ok(())
}
