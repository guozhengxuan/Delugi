//! Lifecycle adapter for the two native Autobahn process profiles.
use core_api::ProtocolFactory;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::os::unix::{
    fs::{DirBuilderExt, PermissionsExt},
    process::CommandExt,
};
use std::path::{Path, PathBuf};
use std::process::Command;

pub struct Autobahn(&'static str);
pub const NORMAL: Autobahn = Autobahn("autobahn");
pub const BLIPS: Autobahn = Autobahn("autobahn-blips");

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Config {
    schema: String,
    profile: String,
    directory: PathBuf,
    committee_sha256: String,
    role: Role,
    nodes: u32,
    correct: Vec<u32>,
}

#[derive(Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "kebab-case")]
enum Role {
    Primary,
    Worker,
}

// The disruption profile converts these tags into its native effect enum.
// Validate the tagged schedule before starting either native process.
#[derive(Deserialize)]
struct BlipSchedule {
    simulate_asynchrony: bool,
    asynchrony_type: Vec<u8>,
    asynchrony_start: Vec<u64>,
    asynchrony_duration: Vec<u64>,
    affected_nodes: Vec<u64>,
}

impl BlipSchedule {
    fn validate(&self, nodes: u32) -> Result<(), String> {
        let len = self.asynchrony_type.len();
        if self.asynchrony_type.iter().any(|tag| *tag > 4)
            || self.asynchrony_start.len() != len
            || self.asynchrony_duration.len() != len
            || self.affected_nodes.len() != len
            || self.affected_nodes.iter().any(|n| *n > u64::from(nodes))
            || self
                .asynchrony_start
                .iter()
                .zip(&self.asynchrony_duration)
                .any(|(start, duration)| start.checked_add(*duration).is_none())
            || (self.simulate_asynchrony && len == 0)
        {
            return Err("invalid native Autobahn disruption schedule".into());
        }
        Ok(())
    }
}

impl Autobahn {
    fn sibling(&self, suffix: &str) -> Result<PathBuf, String> {
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        let path = exe.with_file_name(format!("{}-{suffix}", self.0));
        if path.is_file() {
            Ok(path)
        } else {
            Err(format!("missing {} artifact: {}", self.0, path.display()))
        }
    }
    pub fn installed(&self) -> bool {
        self.sibling("native").is_ok() && self.sibling("verifier").is_ok()
    }

    fn config(&self, bytes: &[u8]) -> Result<Config, String> {
        let c: Config = serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
        if c.schema != "autobahn-roles-v1"
            || c.profile != self.0
            || !c.directory.is_absolute()
            || c.nodes < 4
            || c.correct.is_empty()
            || c.correct.iter().any(|x| *x >= c.nodes)
            || c.correct.windows(2).any(|p| p[0] >= p[1])
        {
            return Err("invalid native Autobahn run configuration".into());
        }
        let committee = fs::read(c.directory.join("committee.json")).map_err(|e| e.to_string())?;
        if format!("{:x}", Sha256::digest(&committee)) != c.committee_sha256 {
            return Err("native Autobahn committee digest differs from run configuration".into());
        }
        Ok(c)
    }

    fn verify(&self, bytes: &[u8], path: &Path, mode: &str) -> Result<String, String> {
        let config = self.config(bytes)?;
        let command =
            std::env::var_os("DELUGI_AUTOBAHN_PYTHON").unwrap_or_else(|| "python3".into());
        let out = Command::new(command)
            .arg("-I")
            .arg("-B")
            .arg("-c")
            .arg(include_str!("verify_output.py"))
            .arg(mode)
            .arg(self.sibling("verifier")?)
            .arg(path)
            .arg(serde_json::to_string(&config).map_err(|e| e.to_string())?)
            .output()
            .map_err(|e| e.to_string())?;
        if !out.status.success() {
            return Err(String::from_utf8_lossy(&out.stderr).trim().to_owned());
        }
        String::from_utf8(out.stdout)
            .map(|s| s.trim_end().to_owned())
            .map_err(|e| e.to_string())
    }
}

impl ProtocolFactory for Autobahn {
    fn name(&self) -> &'static str {
        self.0
    }
    fn generate_keys(&self, directory: &Path, nodes: usize) -> Result<String, String> {
        if nodes < 4 {
            return Err("Autobahn requires at least four nodes".into());
        }
        let exe = self.sibling("native")?;
        // Reserve this private directory; never overwrite keys from an earlier run.
        let mut builder = fs::DirBuilder::new();
        builder
            .mode(0o700)
            .create(directory)
            .map_err(|e| e.to_string())?;
        let mut public = Vec::new();
        for id in 0..nodes {
            let path = directory.join(format!("key-{id}.json"));
            let result = Command::new(&exe)
                .args(["generate_keys", "--filename"])
                .arg(&path)
                .output()
                .map_err(|e| e.to_string())?;
            if !result.status.success() {
                return Err(String::from_utf8_lossy(&result.stderr).to_string());
            }
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600))
                .map_err(|e| e.to_string())?;
            let key: serde_json::Value =
                serde_json::from_slice(&fs::read(path).map_err(|e| e.to_string())?)
                    .map_err(|e| e.to_string())?;
            let name = key["name"]
                .as_str()
                .ok_or("native key generator omitted authority name")?;
            public.push(name.to_owned());
        }
        Ok(serde_json::json!({"profile":self.0,"authorities":public}).to_string())
    }
    fn run(&self, bytes: &[u8], id: u32) -> Result<(), String> {
        let c = self.config(bytes)?;
        if self.0 == BLIPS.0 {
            let bytes = fs::read(c.directory.join("parameters.json")).map_err(|e| e.to_string())?;
            let schedule: BlipSchedule =
                serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
            schedule.validate(c.nodes)?;
        }
        if id >= c.nodes {
            return Err("replica ID outside native committee".into());
        }
        let role = if c.role == Role::Primary {
            "primary"
        } else {
            "worker-0"
        };
        let dir = c.directory;
        let mut cmd = Command::new(self.sibling("native")?);
        cmd.args(["-vv", "run", "--keys"])
            .arg(dir.join("keys").join(format!("key-{id}.json")))
            .arg("--committee")
            .arg(dir.join("committee.json"))
            .arg("--parameters")
            .arg(dir.join("parameters.json"))
            .arg("--store")
            .arg(dir.join(format!("store-{id}-{role}")))
            .env(
                "BENCHMARK_OBSERVER_DIR",
                dir.join(format!("observer-{id}/{role}")),
            );
        if c.role == Role::Primary {
            cmd.arg("primary").env(
                "DELUGI_AUTOBAHN_SLOT_EVIDENCE",
                dir.join(format!("observer-{id}/proofs")),
            );
        } else {
            cmd.args(["worker", "--id", "0"])
                .env_remove("DELUGI_AUTOBAHN_SLOT_EVIDENCE");
        }
        Err(cmd.exec().to_string())
    }
    fn verify_ledger(&self, c: &[u8], path: &Path) -> Result<String, String> {
        self.verify(c, path, "ledger")
    }
    fn verify_archive(&self, c: &[u8], path: &Path) -> Result<String, String> {
        self.verify(c, path, "archive")
    }
}

#[cfg(test)]
#[path = "../first_view_timer.rs"]
mod first_view_timer;

#[cfg(test)]
mod tests {
    use super::BlipSchedule;

    #[test]
    fn disruption_schedule_checks_tags_lengths_and_committee() {
        let mut schedule = BlipSchedule {
            simulate_asynchrony: true,
            asynchrony_type: vec![1, 4],
            asynchrony_start: vec![1, 3],
            asynchrony_duration: vec![1, 2],
            affected_nodes: vec![1, 4],
        };
        assert!(schedule.validate(4).is_ok());
        schedule.asynchrony_type[0] = 5;
        assert!(schedule.validate(4).is_err());
        schedule.asynchrony_type[0] = 0;
        schedule.affected_nodes[1] = 5;
        assert!(schedule.validate(4).is_err());
        schedule.affected_nodes.pop();
        assert!(schedule.validate(4).is_err());
    }
}
