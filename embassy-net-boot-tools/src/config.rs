//! Target configuration (IP address + UDP port): CLI override >
//! environment variables `FW_ADDR` / `FW_PORT` > `.cargo/config.toml` files
//! (`[env]` section, walking up to the root) > defaults (`127.0.0.1:4242`).

use std::collections::BTreeMap;
use std::net::{SocketAddr, ToSocketAddrs};
use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::error::ClientError;

/// Network target: address (IP or hostname) + UDP port of the `embassy-net-boot` firmware.
#[derive(Debug, Clone)]
pub struct TargetConfig {
    /// IP address or hostname of the board.
    pub addr: String,
    /// UDP listening port of the board (protocol default: 4242).
    pub port: u16,
}

impl TargetConfig {
    /// Resolve the target to a `SocketAddr` (literal IP or hostname via DNS).
    ///
    /// # Errors
    /// - `ClientError::InvalidConfig` if the address cannot be resolved.
    pub fn socket_addr(&self) -> Result<SocketAddr, ClientError> {
        let s = format!("{}:{}", self.addr, self.port);
        s.to_socket_addrs()
            .map_err(|e| ClientError::InvalidConfig(format!("resolving {s}: {e}")))?
            .next()
            .ok_or_else(|| ClientError::InvalidConfig(format!("no address for {s}")))
    }
}

/// Content of a `.cargo/config.toml` file: only the `[env]` section interests us.
#[derive(Deserialize, Default)]
struct CargoConfigToml {
    /// Declared environment variables.
    #[serde(default)]
    env: BTreeMap<String, EnvValue>,
}

/// Value of an `[env]` entry: either a simple string, or a table
/// `{ value, force, relative }`.
#[derive(Deserialize)]
#[serde(untagged)]
enum EnvValue {
    /// Simple form: `KEY = "value"`.
    Plain(String),
    /// Table form: `KEY = { value = "...", force = true, relative = true }`.
    Table {
        /// Variable value.
        value: String,
        /// `force = true`: overwrites even a value already defined higher up.
        #[serde(default)]
        force: bool,
        /// `relative = true`: the value is relative to the `.cargo` directory.
        #[serde(default)]
        relative: bool,
    },
}

impl EnvValue {
    /// The textual value.
    fn value(&self) -> &str {
        match self {
            EnvValue::Plain(s) => s,
            EnvValue::Table { value, .. } => value,
        }
    }

    /// `true` if `force = true`.
    fn is_force(&self) -> bool {
        matches!(self, EnvValue::Table { force: true, .. })
    }

    /// `true` if `relative = true`.
    fn is_relative(&self) -> bool {
        matches!(self, EnvValue::Table { relative: true, .. })
    }
}

/// Collect `.cargo/config` / `.cargo/config.toml` files walking from `start`
/// up to the root, ordered from farthest to nearest.
pub fn collect_config_files(start: &Path) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    let mut current = Some(start);
    while let Some(dir) = current {
        dirs.push(dir.to_path_buf());
        current = dir.parent();
    }
    dirs.reverse();

    let mut files = Vec::new();
    for dir in dirs {
        let cargo_dir = dir.join(".cargo");
        for name in ["config", "config.toml"] {
            let candidate = cargo_dir.join(name);
            if candidate.is_file() {
                files.push(candidate);
            }
        }
    }
    files
}

/// Merge the `[env]` section of found files (useful as fallback outside runner).
///
/// The value closest to `start` wins, unless `force = true`.
pub fn load_merged_env(start: &Path) -> BTreeMap<String, String> {
    let mut merged = BTreeMap::new();

    // Walk from nearest to farthest: the closest value wins, unless a
    // `force = true` entry farther away overwrites.
    for file in collect_config_files(start).into_iter().rev() {
        let Ok(content) = std::fs::read_to_string(&file) else {
            continue;
        };
        let Ok(parsed) = toml::from_str::<CargoConfigToml>(&content) else {
            continue;
        };

        let base_dir = file
            .parent()
            .and_then(|p| p.parent())
            .unwrap_or_else(|| Path::new("."));

        for (key, val) in parsed.env {
            let resolved = if val.is_relative() {
                base_dir.join(val.value()).display().to_string()
            } else {
                val.value().to_string()
            };

            if val.is_force() || !merged.contains_key(&key) {
                merged.insert(key, resolved);
            }
        }
    }

    merged
}

/// Default UDP port of the `embassy-net-boot` protocol.
pub const DEFAULT_PORT: u16 = 4242;

/// Environment variable names for the board address, in priority order
/// (lowercase `ota_adresse` is the form expected by the cargo runner;
/// the uppercase form is also accepted).
const ENV_ADDR_KEYS: [&str; 2] = ["ota_adresse", "OTA_ADRESSE"];

/// Environment variable names for the board port.
const ENV_PORT_KEYS: [&str; 2] = ["ota_port", "OTA_PORT"];

/// Names read from the `[env]` section of `.cargo/config.toml` (fallback),
/// in priority order. `FW_ADDR`/`FW_PORT` remain accepted for backward
/// compatibility.
const CONFIG_ADDR_KEYS: [&str; 3] = ["ota_adresse", "OTA_ADRESSE", "FW_ADDR"];

/// Names read from the `[env]` section of `.cargo/config.toml` for the port.
const CONFIG_PORT_KEYS: [&str; 3] = ["ota_port", "OTA_PORT", "FW_PORT"];

/// Return the first value found among `keys` via `get`.
fn lookup(get: &dyn Fn(&str) -> Option<String>, keys: &[&str]) -> Option<String> {
    keys.iter().find_map(|k| get(k))
}

/// Core of the resolution, testable without touching the process environment.
///
/// Priority for the address: `override_addr` (CLI argument) > environment
/// variables `ota_adresse`/`OTA_ADRESSE` > `[env]` section of
/// `.cargo/config.toml` > **error** (no default address).
///
/// Priority for the port: `override_port` (CLI) > env `ota_port`/`OTA_PORT` >
/// config.toml > [`DEFAULT_PORT`] (4242, protocol constant).
fn resolve_inner(
    override_addr: Option<String>,
    override_port: Option<u16>,
    get_env: &dyn Fn(&str) -> Option<String>,
    merged_config: &BTreeMap<String, String>,
) -> Result<TargetConfig, String> {
    let addr = override_addr
        .or_else(|| lookup(get_env, &ENV_ADDR_KEYS))
        .or_else(|| lookup(&|k| merged_config.get(k).cloned(), &CONFIG_ADDR_KEYS))
        .ok_or_else(|| {
            "board address not provided: pass --addr <ip> or define the \
             ota_adresse environment variable (or OTA_ADRESSE)"
                .to_string()
        })?;
    let port_str = override_port
        .map(|p| p.to_string())
        .or_else(|| lookup(get_env, &ENV_PORT_KEYS))
        .or_else(|| lookup(&|k| merged_config.get(k).cloned(), &CONFIG_PORT_KEYS))
        .unwrap_or_else(|| DEFAULT_PORT.to_string());
    let port = port_str
        .parse::<u16>()
        .map_err(|_| format!("invalid port: {port_str} (--port, ota_port or OTA_PORT)"))?;
    Ok(TargetConfig { addr, port })
}

/// Resolve the target configuration.
///
/// If the address/port are not provided as arguments (override), check for
/// the presence of `ota_adresse` / `ota_port` environment variables (uppercase
/// `OTA_ADRESSE` / `OTA_PORT` forms also accepted), then the `[env]` section
/// of `.cargo/config.toml` files walked up from the current directory.
///
/// # Errors
/// - `Err(String)` if no address is found, or if the port is invalid.
pub fn resolve_target_config(
    override_addr: Option<String>,
    override_port: Option<u16>,
) -> Result<TargetConfig, String> {
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let merged = load_merged_env(&cwd);
    resolve_inner(
        override_addr,
        override_port,
        &|k| std::env::var(k).ok(),
        &merged,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overrides_take_priority() {
        let cfg = resolve_target_config(Some("10.0.0.7".into()), Some(5555)).expect("cfg");
        assert_eq!(cfg.addr, "10.0.0.7");
        assert_eq!(cfg.port, 5555);
        let sa = cfg.socket_addr().expect("socket");
        assert_eq!(sa.port(), 5555);
    }

    /// Dummy environments for testing `resolve_inner` without touching the process.
    fn env_none(_: &str) -> Option<String> {
        None
    }

    #[test]
    fn resolve_via_env_ota_lowercase() {
        // Neither --addr nor --port: use ota_adresse / ota_port.
        let env = |k: &str| match k {
            "ota_adresse" => Some("192.168.10.5".to_string()),
            "ota_port" => Some("5000".to_string()),
            _ => None,
        };
        let cfg = resolve_inner(None, None, &env, &BTreeMap::new()).expect("cfg");
        assert_eq!(cfg.addr, "192.168.10.5");
        assert_eq!(cfg.port, 5000);
    }

    #[test]
    fn resolve_via_env_ota_uppercase() {
        let env = |k: &str| match k {
            "OTA_ADRESSE" => Some("10.1.2.3".to_string()),
            "OTA_PORT" => Some("4243".to_string()),
            _ => None,
        };
        let cfg = resolve_inner(None, None, &env, &BTreeMap::new()).expect("cfg");
        assert_eq!(cfg.addr, "10.1.2.3");
        assert_eq!(cfg.port, 4243);
    }

    #[test]
    fn resolve_cli_takes_priority_over_env() {
        let env = |k: &str| match k {
            "ota_adresse" => Some("1.1.1.1".to_string()),
            "ota_port" => Some("1111".to_string()),
            _ => None,
        };
        let cfg =
            resolve_inner(Some("2.2.2.2".into()), Some(2222), &env, &BTreeMap::new()).expect("cfg");
        assert_eq!(cfg.addr, "2.2.2.2");
        assert_eq!(cfg.port, 2222);
    }

    #[test]
    fn resolve_env_takes_priority_over_config() {
        let env = |k: &str| match k {
            "ota_adresse" => Some("9.9.9.9".to_string()),
            _ => None,
        };
        let mut merged = BTreeMap::new();
        merged.insert("ota_adresse".to_string(), "8.8.8.8".to_string());
        let cfg = resolve_inner(None, None, &env, &merged).expect("cfg");
        assert_eq!(cfg.addr, "9.9.9.9");
    }

    #[test]
    fn resolve_fallback_config_toml() {
        // No process env: the [env] section of .cargo/config.toml provides ota_adresse.
        let mut merged = BTreeMap::new();
        merged.insert("ota_adresse".to_string(), "172.16.0.9".to_string());
        merged.insert("ota_port".to_string(), "4242".to_string());
        let cfg = resolve_inner(None, None, &env_none, &merged).expect("cfg");
        assert_eq!(cfg.addr, "172.16.0.9");
        assert_eq!(cfg.port, 4242);
    }

    #[test]
    fn resolve_backward_compat_fw_addr_fw_port() {
        let mut merged = BTreeMap::new();
        merged.insert("FW_ADDR".to_string(), "172.16.0.10".to_string());
        merged.insert("FW_PORT".to_string(), "5555".to_string());
        let cfg = resolve_inner(None, None, &env_none, &merged).expect("cfg");
        assert_eq!(cfg.addr, "172.16.0.10");
        assert_eq!(cfg.port, 5555);
    }

    #[test]
    fn resolve_with_nothing_errors_on_address() {
        // Neither --addr nor ota_adresse (env or config): explicit error.
        let r = resolve_inner(None, None, &env_none, &BTreeMap::new());
        let msg = r.expect_err("expected error");
        assert!(msg.contains("ota_adresse"), "message: {msg}");
        assert!(msg.contains("--addr"), "message: {msg}");
    }

    #[test]
    fn resolve_port_default_4242() {
        // Address provided, no port: default = protocol constant.
        let env = |k: &str| match k {
            "ota_adresse" => Some("1.2.3.4".to_string()),
            _ => None,
        };
        let cfg = resolve_inner(None, None, &env, &BTreeMap::new()).expect("cfg");
        assert_eq!(cfg.port, DEFAULT_PORT);
        assert_eq!(DEFAULT_PORT, 4242);
    }

    #[test]
    fn resolve_invalid_port() {
        let env = |k: &str| match k {
            "ota_adresse" => Some("1.2.3.4".to_string()),
            "ota_port" => Some("not-a-port".to_string()),
            _ => None,
        };
        let r = resolve_inner(None, None, &env, &BTreeMap::new());
        assert!(r.expect_err("error").contains("invalid port"));
        // Port too large also.
        let env2 = |k: &str| match k {
            "ota_adresse" => Some("1.2.3.4".to_string()),
            "ota_port" => Some("99999".to_string()),
            _ => None,
        };
        assert!(resolve_inner(None, None, &env2, &BTreeMap::new()).is_err());
    }

    #[test]
    fn socket_addr_hostname() {
        let cfg = TargetConfig {
            addr: "localhost".into(),
            port: 4242,
        };
        let sa = cfg.socket_addr().expect("localhost resolution");
        assert_eq!(sa.port(), 4242);
    }

    #[test]
    fn socket_addr_invalid() {
        let cfg = TargetConfig {
            addr: "256.256.256.256".into(),
            port: 4242,
        };
        // 256.256.256.256 is not an IP; to_socket_addrs may or may not fail
        // depending on DNS; we just check we don't panic.
        let _ = cfg.socket_addr();
    }

    #[test]
    fn merged_env_from_temp_dir() {
        // Build a temporary tree: root/.cargo/config.toml (far) and
        // root/sub/.cargo/config.toml (near, priority unless force).
        let base = std::env::temp_dir().join(format!("dtf-cfg-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let far = base.join("project");
        let near = base.join("project/src");
        std::fs::create_dir_all(far.join(".cargo")).expect("mkdir far");
        std::fs::create_dir_all(near.join(".cargo")).expect("mkdir near");
        std::fs::write(
            far.join(".cargo/config.toml"),
            "[env]\nFW_ADDR = \"1.1.1.1\"\nFW_PORT = \"1111\"\nOTHER = \"far\"\n",
        )
        .expect("write far");
        std::fs::write(
            near.join(".cargo/config.toml"),
            "[env]\nFW_ADDR = \"2.2.2.2\"\nFORCED = { value = \"near\", force = true }\nREL = { value = \"res.bin\", relative = true }\n",
        )
        .expect("write near");
        // force=true in the far file: overwrites the near value.
        std::fs::write(
            far.join(".cargo/config.toml"),
            "[env]\nFW_ADDR = \"1.1.1.1\"\nFW_PORT = \"1111\"\nOTHER = \"far\"\nFORCED = { value = \"far\", force = true }\n",
        )
        .expect("rewrite far");

        let env = load_merged_env(&near);
        assert_eq!(env.get("FW_ADDR").map(String::as_str), Some("2.2.2.2")); // near wins
        assert_eq!(env.get("FW_PORT").map(String::as_str), Some("1111")); // only far defines it
        assert_eq!(env.get("OTHER").map(String::as_str), Some("far"));
        assert_eq!(env.get("FORCED").map(String::as_str), Some("far")); // force overwrites
        let rel = env.get("REL").expect("REL");
        assert!(
            rel.ends_with("res.bin") && rel.contains("project"),
            "relative resolved: {rel}"
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn collect_config_files_order() {
        let base = std::env::temp_dir().join(format!("dtf-cfg-test2-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let sub = base.join("a/b");
        std::fs::create_dir_all(sub.join(".cargo")).expect("mkdir");
        std::fs::create_dir_all(base.join(".cargo")).expect("mkdir");
        std::fs::write(base.join(".cargo/config.toml"), "[env]\n").expect("w1");
        std::fs::write(sub.join(".cargo/config"), "[env]\n").expect("w2");
        let files = collect_config_files(&sub);
        assert_eq!(files.len(), 2);
        // The farthest (base) first.
        assert!(files[0].starts_with(&base) && !files[0].starts_with(&sub));
        assert!(files[1].starts_with(&sub));
        let _ = std::fs::remove_dir_all(&base);
    }
}
