//! Lifecycle adapter for the two independently compiled Simple-IT author nodes.
use core_api::ProtocolFactory;
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{BufRead, BufReader};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;

pub struct Factory(pub &'static str);
pub const MEMPOOL: Factory = Factory("simpleit-mempool");
pub const DISPERSED: Factory = Factory("simpleit-dispersed");

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Configuration {
    schema: u32,
    protocol: String,
    run_id: String,
    committee: PathBuf,
    parameters: PathBuf,
    replicas: Vec<Replica>,
    observers: Vec<usize>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Replica {
    workload: PathBuf,
    workload_sha256: String,
    tls: PathBuf,
    key: PathBuf,
    store: PathBuf,
    output: PathBuf,
}

fn read(path: &Path) -> Result<Vec<u8>, String> {
    fs::read(path).map_err(|e| format!("{}: {e}", path.display()))
}

fn json_file(path: &Path) -> Result<Value, String> {
    serde_json::from_slice(&read(path)?).map_err(|e| format!("{}: {e}", path.display()))
}

impl Factory {
    fn config(&self, bytes: &[u8]) -> Result<Configuration, String> {
        let cfg: Configuration = serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
        if cfg.schema != 1
            || cfg.protocol != self.0
            || ![4, 10, 50].contains(&cfg.replicas.len())
            || cfg.observers.is_empty()
            || cfg.observers.iter().any(|i| *i >= cfg.replicas.len())
            || !cfg.observers.windows(2).all(|w| w[0] < w[1])
        {
            return Err("invalid Simple-IT profile, committee or observer set".into());
        }
        Ok(cfg)
    }

    fn binary(&self) -> Result<PathBuf, String> {
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        Ok(exe.with_file_name(format!("{}-native", self.0)))
    }

    fn command(&self) -> Result<Command, String> {
        Ok(Command::new(self.binary()?))
    }

    fn replica<'a>(&self, cfg: &'a Configuration, id: usize) -> Result<&'a Replica, String> {
        let replica = cfg.replicas.get(id).ok_or("replica outside committee")?;
        let raw = read(&replica.workload)?;
        let value: Value = serde_json::from_slice(&raw).map_err(|e| e.to_string())?;
        if format!("{:x}", Sha256::digest(&raw)) != replica.workload_sha256
            || value["id"].as_u64() != Some(id as u64)
            || value["run_id"].as_str() != Some(&cfg.run_id)
            || value["directory"].as_str().map(Path::new) != Some(replica.output.as_path())
        {
            return Err(format!("workload binding mismatch at replica {id}"));
        }
        Ok(replica)
    }

    fn verify_replica(&self, cfg: &Configuration, id: usize) -> Result<Value, String> {
        let r = self.replica(cfg, id)?;
        // The embedded checker invokes the matching native signature/typed-header
        // verifier, then replays the observer-signed DECIDE quorum transcript.
        let out = Command::new("python3")
            .args([
                "-I",
                "-B",
                "-c",
                include_str!("../evidence/verify.py"),
                "--variant",
                self.0,
            ])
            .arg("--node")
            .arg(self.binary()?)
            .arg("--configuration")
            .arg(&r.workload)
            .arg("--directory")
            .arg(&r.output)
            .output()
            .map_err(|e| e.to_string())?;
        if !out.status.success() {
            return Err(format!(
                "native verifier failed at {id}: {}",
                String::from_utf8_lossy(&out.stderr)
            ));
        }
        let result: Value = serde_json::from_slice(&out.stdout).map_err(|e| e.to_string())?;
        if result["verified"] != true || result["id"].as_u64() != Some(id as u64) {
            return Err(format!("invalid native verifier result at {id}"));
        }
        Ok(result)
    }
}

// Local materialization timestamps and origin credit differ across replicas. Native
// verification has already re-decoded each header's bytes and all transaction IDs.
fn check_prefixes(cfg: &Configuration) -> Result<usize, String> {
    let mut streams = Vec::new();
    for &i in &cfg.observers {
        let file = fs::File::open(cfg.replicas[i].output.join("output.jsonl"))
            .map_err(|e| e.to_string())?;
        streams.push(BufReader::new(file).lines());
    }
    let mut ordinal = 0;
    loop {
        let mut identity = None;
        for stream in &mut streams {
            if let Some(row) = stream.next() {
                let row: Value = serde_json::from_str(&row.map_err(|e| e.to_string())?)
                    .map_err(|e| e.to_string())?;
                if row["ordinal"].as_u64() != Some(ordinal as u64) {
                    return Err("non-contiguous output".into());
                }
                let item = (
                    row["round"].as_u64().ok_or("missing round")?,
                    row["native_header_bincode_hex"]
                        .as_str()
                        .ok_or("missing native header")?
                        .to_owned(),
                );
                if let Some(previous) = &identity {
                    if previous != &item {
                        return Err(format!("different materialized output at {ordinal}"));
                    }
                } else {
                    identity = Some(item);
                }
            }
        }
        if identity.is_none() {
            return Ok(ordinal);
        }
        ordinal += 1;
    }
}

impl ProtocolFactory for Factory {
    fn name(&self) -> &'static str {
        self.0
    }

    fn run(&self, configuration: &[u8], id: u32) -> Result<(), String> {
        let cfg = self.config(configuration)?;
        let r = self.replica(&cfg, id as usize)?;
        // exec preserves the replica PID for fault injection and process accounting.
        Err(self
            .command()?
            .arg("-vv")
            .arg("run")
            .arg("--edkeys")
            .arg(&r.key)
            .arg("--committee")
            .arg(&cfg.committee)
            .arg("--parameters")
            .arg(&cfg.parameters)
            .arg("--store")
            .arg(&r.store)
            .arg("primary")
            .env("DELUGI_SIMPLEIT_WORKLOAD", &r.workload)
            .env("DELUGI_SIMPLEIT_TLS", &r.tls)
            .exec()
            .to_string())
    }

    fn generate_keys(&self, directory: &Path, nodes: usize) -> Result<String, String> {
        if ![4, 10, 50].contains(&nodes) {
            return Err("expected 4, 10 or 50 validators".into());
        }
        fs::DirBuilder::new()
            .mode(0o700)
            .create(directory)
            .map_err(|e| e.to_string())?;
        for id in 0..nodes {
            let key = directory.join(format!("node-{id}.json"));
            let result = self
                .command()?
                .arg("generate_keys")
                .arg("--filename")
                .arg(&key)
                .output()
                .map_err(|e| e.to_string())?;
            if !result.status.success() {
                return Err(format!("native keygen failed at {id}"));
            }
            fs::set_permissions(&key, fs::Permissions::from_mode(0o600))
                .map_err(|e| e.to_string())?;
        }
        if self.0 == DISPERSED.0 {
            let output = self
                .command()?
                .current_dir(directory)
                .args(["generate_bls_keys", "--nodes"])
                .arg(nodes.to_string())
                .arg("--threshold")
                .arg(((nodes - 1) / 3).to_string())
                .args(["--path", "bls-x.json"])
                .output()
                .map_err(|e| e.to_string())?;
            if !output.status.success() {
                return Err("native dispersed threshold key generation failed".into());
            }
            for entry in fs::read_dir(directory).map_err(|e| e.to_string())? {
                let path = entry.map_err(|e| e.to_string())?.path();
                fs::set_permissions(path, fs::Permissions::from_mode(0o600))
                    .map_err(|e| e.to_string())?;
            }
        }
        Ok(json!({"protocol":self.0,"nodes":nodes}).to_string())
    }

    fn verify_ledger(&self, configuration: &[u8], path: &Path) -> Result<String, String> {
        let cfg = self.config(configuration)?;
        let id = cfg
            .observers
            .iter()
            .find(|&&id| cfg.replicas[id].output.join("final.json") == path)
            .ok_or("ledger outside configured observer set")?;
        Ok(self.verify_replica(&cfg, *id)?.to_string())
    }

    fn verify_archive(&self, configuration: &[u8], index: &Path) -> Result<String, String> {
        let cfg = self.config(configuration)?;
        let expected =
            json!({"schema":1,"protocol":self.0,"run_id":cfg.run_id,"observers":cfg.observers});
        if json_file(index)? != expected {
            return Err("archive index does not match configured cohort".into());
        }
        let replicas = cfg
            .observers
            .iter()
            .map(|&i| self.verify_replica(&cfg, i))
            .collect::<Result<Vec<_>, _>>()?;
        let longest_prefix = check_prefixes(&cfg)?;
        Ok(json!({"schema":1,"verified":true,"protocol":self.0,"run_id":cfg.run_id,"replicas":replicas,
            "longest_prefix":longest_prefix,"exact_header_prefix_agreement":true}).to_string())
    }
}
