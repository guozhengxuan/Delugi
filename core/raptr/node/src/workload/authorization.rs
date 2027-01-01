//! Pre-arm authorization of deterministic synthetic requests. A signature
//! authorizes one origin's finite request generator, never arbitrary clients.
use super::Workload;
use crate::config::{self, Committee, Keys, TransactionAuthentication};
use anyhow::{ensure, Context, Result};
use serde_json::Value;
use shared_metrics::Operation;
use std::{fs, io::Read, path::Path, time::Duration};
use tokio::time::Instant;

const DOMAIN: &[u8] = b"delugi-raptr-finite-native-requests-v1\0";
const BUNDLE: &str = "finite_request_authorizations_hex";
const SIGNATURE: &str = "finite_request_authorization_hex";

// The configuration digest binds the run, mode, scheduled origin counts,
// body size and all other settings. The committee digest binds signer keys.
fn statement(configuration: &str, committee: &str, origin: u32) -> Vec<u8> {
    [
        DOMAIN,
        configuration.as_bytes(),
        committee.as_bytes(),
        &origin.to_le_bytes(),
    ]
    .concat()
}

pub(crate) fn verify(
    cfg: &config::Config,
    manifest: &Value,
    configuration: &str,
    committee_hash: &str,
    committee: &Committee,
    origin: u32,
) -> Result<()> {
    if cfg.transaction_authentication == TransactionAuthentication::FullyVerified {
        ensure!(
            manifest.get(SIGNATURE).is_none() && manifest.get(BUNDLE).is_none(),
            "unexpected manifest authorization"
        );
        return Ok(());
    }
    ensure!(
        manifest["origin"].as_u64() == Some(u64::from(origin))
            && manifest["configuration_sha256"].as_str() == Some(configuration),
        "manifest authorization binding mismatch"
    );
    if cfg.deployment_profile.is_some() {
        let signatures = manifest[BUNDLE]
            .as_array()
            .context("missing origin authorizations")?;
        ensure!(
            signatures.len() == committee.members.len()
                && signatures.get(origin as usize) == Some(&manifest[SIGNATURE]),
            "incomplete or inconsistent origin authorizations"
        );
        for (i, signature) in signatures.iter().enumerate() {
            check(
                signature,
                i as u32,
                configuration,
                committee_hash,
                committee,
            )?;
        }
        Ok(())
    } else {
        ensure!(
            manifest.get(BUNDLE).is_none(),
            "unexpected remote authorizations"
        );
        check(
            &manifest[SIGNATURE],
            origin,
            configuration,
            committee_hash,
            committee,
        )
    }
}

fn check(
    encoded: &Value,
    origin: u32,
    configuration: &str,
    committee_hash: &str,
    committee: &Committee,
) -> Result<()> {
    let member = committee
        .members
        .get(origin as usize)
        .context("unknown manifest signer")?;
    ensure!(member.id == origin, "wrong manifest signer");
    let public = shared_crypto::PublicKey::from_bytes(&config::unhex(&member.transport_public)?)?;
    let hex = encoded.as_str().context("missing manifest authorization")?;
    ensure!(hex.len() == 128, "invalid authorization length");
    let signature = shared_crypto::Signature::from_bytes(&config::unhex(hex)?)?;
    shared_crypto::verify_ed25519_strict(
        &public,
        &statement(configuration, committee_hash, origin),
        &signature,
        Operation::WorkloadManifestVerify,
    )
    .map_err(anyhow::Error::msg)
}

async fn read_when_ready(file: &Path, deadline: Instant) -> Result<Value> {
    loop {
        match fs::File::open(file) {
            Ok(reader) => {
                let mut bytes = Vec::new();
                reader.take(65537).read_to_end(&mut bytes)?;
                ensure!(bytes.len() <= 65536, "oversized workload authorization");
                return Ok(serde_json::from_slice(&bytes)?);
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                ensure!(
                    Instant::now() < deadline,
                    "missing authorization at {}",
                    file.display()
                );
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            Err(e) => return Err(e.into()),
        }
    }
}

fn publish(path: &Path, value: &Value) -> Result<()> {
    let pending = path.with_extension("pending");
    config::write_json_new(&pending, value, false)?;
    fs::rename(pending, path)?;
    Ok(())
}

impl Workload {
    pub(crate) async fn publish_manifest(&mut self, keys: &Keys, hash: &str) -> Result<()> {
        let path = |id| {
            self.config
                .output_directory
                .join(format!("node-{id}/workload-manifest.json"))
        };
        let mut manifest = self.manifest(hash)?;
        let mode = self.config.transaction_authentication;
        if mode == TransactionAuthentication::FullyVerified {
            return config::write_json_new(&path(self.id), &manifest, false);
        }
        let committee_hash = config::hex(&keys.public_hash);
        let signature = shared_crypto::sign_ed25519(
            &keys.transport,
            &statement(hash, &committee_hash, self.id),
            Operation::WorkloadManifestSign,
        );
        manifest[SIGNATURE] = config::hex(&signature).into();
        let deadline = Instant::now() + Duration::from_secs(240);
        if self.config.deployment_profile.is_some() {
            // Hosts have separate filesystems. Relay only public signatures.
            // Keep the entire checked set inside the receipted manifest.
            let own = path(self.id);
            publish(
                &own.with_file_name("authorization.json"),
                &serde_json::json!({
                    "origin": self.id, "configuration_sha256": hash, (SIGNATURE): manifest[SIGNATURE]
                }),
            )?;
            manifest[BUNDLE] =
                read_when_ready(&own.with_file_name("authorizations.json"), deadline).await?;
            verify(
                &self.config,
                &manifest,
                hash,
                &committee_hash,
                &keys.committee,
                self.id,
            )?;
            publish(&own, &manifest)?;
        } else {
            publish(&path(self.id), &manifest)?;
            for member in &keys.committee.members {
                let peer = read_when_ready(&path(member.id), deadline).await?;
                verify(
                    &self.config,
                    &peer,
                    hash,
                    &committee_hash,
                    &keys.committee,
                    member.id,
                )?;
            }
        }
        self.manifests_verified = true;
        Ok(())
    }
}
