use std::ffi::OsString;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};

use serde::Deserialize;
#[cfg(test)]
use sha2::{Digest, Sha256};

use crate::managed_agents::{
    validate_heartbeat_preflight_configuration, HeartbeatHarnessStamp, ManagedAgentPairRuntime,
    ManagedAgentRecord, ManagedAgentRuntimeKey, DEFAULT_ACP_COMMAND,
};

const CONFIG_ENV: &str = "BUZZ_ACP_HEARTBEAT_PREFLIGHT_CONFIG";
const REQUIRED_ENV: &str = "BUZZ_ACP_HEARTBEAT_PREFLIGHT_REQUIRED";
const POLICY_FILE_ENV: &str = "BUZZ_ACP_HEARTBEAT_PREFLIGHT_POLICY_FILE";
const POLICY_SHA256_ENV: &str = "BUZZ_ACP_HEARTBEAT_PREFLIGHT_POLICY_SHA256";
const HEARTBEAT_INTERVAL_ENV: &str = "BUZZ_ACP_HEARTBEAT_INTERVAL";
const CAPABILITY_COMMAND: &str = "heartbeat-preflight-capability";
const CAPABILITY_KIND: &str = "buzz_acp_heartbeat_preflight_capability";
const CAPABILITY_PROTOCOL_VERSION: u32 = 1;
const BUILD_CAPABILITY: &str = "buzz-acp-source-witness-gateway-v1";
const CONTROL_ENV_KEYS: &[&str] = &[
    CONFIG_ENV,
    REQUIRED_ENV,
    POLICY_FILE_ENV,
    POLICY_SHA256_ENV,
    HEARTBEAT_INTERVAL_ENV,
];

#[derive(Clone, Debug, Eq, PartialEq)]
struct FileIdentity {
    len: u64,
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
}

impl FileIdentity {
    fn from_metadata(metadata: &std::fs::Metadata) -> Self {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            Self {
                len: metadata.len(),
                dev: metadata.dev(),
                ino: metadata.ino(),
            }
        }
        #[cfg(not(unix))]
        Self {
            len: metadata.len(),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct VerifiedHeartbeatHarness {
    pub(super) path: PathBuf,
    pub(super) stamp: HeartbeatHarnessStamp,
    identity: FileIdentity,
}

struct HarnessExpectation {
    path: PathBuf,
    binary_sha256: String,
}

trait HarnessResolver {
    fn resolve(&self) -> Result<HarnessExpectation, String>;
}

struct BundledHarnessResolver;

impl HarnessResolver for BundledHarnessResolver {
    fn resolve(&self) -> Result<HarnessExpectation, String> {
        let executable = std::env::current_exe()
            .map_err(|error| format!("cannot locate this Desktop build: {error}"))?;
        let directory = executable
            .parent()
            .ok_or_else(|| "Desktop executable has no parent directory".to_string())?;
        #[cfg(windows)]
        let filename = "buzz-acp.exe";
        #[cfg(not(windows))]
        let filename = "buzz-acp";
        let binary_sha256 = option_env!("BUZZ_DESKTOP_BUNDLED_BUZZ_ACP_SHA256")
            .filter(|digest| is_lower_hex(digest, 64))
            .ok_or_else(|| {
                "this Desktop build has no exact bundled buzz-acp identity pin".to_string()
            })?;
        Ok(HarnessExpectation {
            path: directory.join(filename),
            binary_sha256: binary_sha256.to_string(),
        })
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct HarnessCapability {
    kind: String,
    protocol_version: u32,
    build_capability: String,
}

trait HarnessProber {
    fn probe(&self, path: &Path) -> Result<HarnessCapability, String>;
}

struct ProcessHarnessProber;

impl HarnessProber for ProcessHarnessProber {
    fn probe(&self, path: &Path) -> Result<HarnessCapability, String> {
        let mut child = Command::new(path)
            .arg(CAPABILITY_COMMAND)
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|error| format!("cannot run bundled buzz-acp capability probe: {error}"))?;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        loop {
            if child
                .try_wait()
                .map_err(|error| format!("cannot wait for buzz-acp capability probe: {error}"))?
                .is_some()
            {
                break;
            }
            if std::time::Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                return Err("bundled buzz-acp capability probe timed out".into());
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let output = child
            .wait_with_output()
            .map_err(|error| format!("cannot read buzz-acp capability probe: {error}"))?;
        if !output.status.success() || output.stdout.len() > 4_096 || !output.stderr.is_empty() {
            return Err("bundled buzz-acp capability probe failed closed".into());
        }
        serde_json::from_slice(&output.stdout)
            .map_err(|error| format!("bundled buzz-acp capability is invalid: {error}"))
    }
}

pub(super) fn verify(
    record: &ManagedAgentRecord,
) -> Result<Option<VerifiedHeartbeatHarness>, String> {
    verify_with(record, &BundledHarnessResolver, &ProcessHarnessProber)
}

fn current_stamp(record: &ManagedAgentRecord) -> Result<Option<HeartbeatHarnessStamp>, String> {
    verify(record).map(|verified| verified.map(|verified| verified.stamp))
}

pub(crate) fn reuse_if_verified(
    app: &tauri::AppHandle,
    record: &mut ManagedAgentRecord,
    runtimes: &mut std::collections::HashMap<ManagedAgentRuntimeKey, ManagedAgentPairRuntime>,
    key: &ManagedAgentRuntimeKey,
) -> Result<bool, String> {
    let running_stamp = match runtimes.get_mut(key) {
        None => return Ok(false),
        Some(runtime) => match runtime
            .child
            .try_wait()
            .map_err(|error| format!("failed to inspect running process: {error}"))?
        {
            None => runtime.heartbeat_harness.clone(),
            Some(_) => return Ok(false),
        },
    };
    let verified = current_stamp(record);
    if verified.as_ref().is_ok_and(|stamp| *stamp == running_stamp) {
        return Ok(true);
    }
    super::stop_managed_agent_pair(app, record, runtimes, key)?;
    verified.map(|_| false)
}

fn verify_with<R: HarnessResolver, P: HarnessProber>(
    record: &ManagedAgentRecord,
    resolver: &R,
    prober: &P,
) -> Result<Option<VerifiedHeartbeatHarness>, String> {
    let Some(designation) = record.heartbeat_preflight.as_ref() else {
        return Ok(None);
    };
    validate_heartbeat_preflight_configuration(
        Some(designation),
        &record.backend,
        &record.acp_command,
        &record.pubkey,
    )?;
    if record.acp_command != DEFAULT_ACP_COMMAND {
        return Err("designated heartbeat preflight requires bundled buzz-acp".into());
    }

    let expected = resolver.resolve()?;
    let identity = validate_path_and_hash(&expected.path, &expected.binary_sha256)?;
    let capability = prober.probe(&expected.path)?;
    if capability.kind != CAPABILITY_KIND
        || capability.protocol_version != CAPABILITY_PROTOCOL_VERSION
        || capability.build_capability != BUILD_CAPABILITY
    {
        return Err("bundled buzz-acp lacks the exact heartbeat-preflight capability".into());
    }
    if validate_path_and_hash(&expected.path, &expected.binary_sha256)? != identity {
        return Err("bundled buzz-acp changed during its capability probe".into());
    }
    Ok(Some(VerifiedHeartbeatHarness {
        path: expected.path,
        stamp: HeartbeatHarnessStamp {
            binary_sha256: expected.binary_sha256,
            protocol_version: capability.protocol_version,
            build_capability: capability.build_capability,
        },
        identity,
    }))
}

fn validate_path_and_hash(path: &Path, expected_sha256: &str) -> Result<FileIdentity, String> {
    if !path.is_absolute() {
        return Err("bundled buzz-acp path is not absolute".into());
    }
    let mut current = PathBuf::new();
    let components: Vec<_> = path.components().collect();
    for (index, component) in components.iter().enumerate() {
        match component {
            Component::Prefix(prefix) => current.push(prefix.as_os_str()),
            Component::RootDir => current.push(Path::new(std::path::MAIN_SEPARATOR_STR)),
            Component::Normal(name) => current.push(name),
            Component::CurDir | Component::ParentDir => {
                return Err("bundled buzz-acp path contains traversal".into());
            }
        }
        let metadata = std::fs::symlink_metadata(&current).map_err(|error| {
            format!(
                "cannot inspect bundled buzz-acp path {}: {error}",
                current.display()
            )
        })?;
        if metadata.file_type().is_symlink() {
            return Err(format!(
                "bundled buzz-acp path component {} is a symlink",
                current.display()
            ));
        }
        if index + 1 == components.len() {
            if !metadata.file_type().is_file() {
                return Err("bundled buzz-acp is not a regular file".into());
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if metadata.permissions().mode() & 0o111 == 0 {
                    return Err("bundled buzz-acp is not executable".into());
                }
            }
            let checked_identity = FileIdentity::from_metadata(&metadata);
            let mut file = std::fs::File::open(path)
                .map_err(|error| format!("cannot open bundled buzz-acp: {error}"))?;
            let opened_identity = FileIdentity::from_metadata(
                &file
                    .metadata()
                    .map_err(|error| format!("cannot inspect open buzz-acp: {error}"))?,
            );
            let mut bytes = Vec::new();
            file.read_to_end(&mut bytes)
                .map_err(|error| format!("cannot hash bundled buzz-acp: {error}"))?;
            let actual_sha256 =
                crate::managed_agents::binary_identity::executable_identity_sha256(&bytes)?;
            if opened_identity != checked_identity
                || actual_sha256 != expected_sha256
                || FileIdentity::from_metadata(
                    &std::fs::symlink_metadata(path)
                        .map_err(|error| format!("cannot recheck bundled buzz-acp: {error}"))?,
                ) != checked_identity
            {
                return Err("bundled buzz-acp does not match this Desktop build".into());
            }
            return Ok(checked_identity);
        }
    }
    Err("bundled buzz-acp path has no file component".into())
}

/// Apply the durable Desktop designation after all layered user env has been
/// written. Every ambient or preconfigured spelling of a control key is
/// removed before the exact owner cadence and policy are set.
pub(super) fn configure_env(
    command: &mut Command,
    record: &ManagedAgentRecord,
) -> Result<(), String> {
    remove_case_variants(command, CONTROL_ENV_KEYS);
    if let Some(designation) = record.heartbeat_preflight.as_ref() {
        validate_heartbeat_preflight_configuration(
            Some(designation),
            &record.backend,
            &record.acp_command,
            &record.pubkey,
        )?;
        command
            .env(REQUIRED_ENV, "true")
            .env(POLICY_FILE_ENV, &designation.policy_file)
            .env(POLICY_SHA256_ENV, &designation.policy_sha256)
            .env(
                HEARTBEAT_INTERVAL_ENV,
                designation.heartbeat_interval_seconds.to_string(),
            );
    } else if let Some(value) = std::env::var_os(CONFIG_ENV).filter(|value| !value.is_empty()) {
        command.env(CONFIG_ENV, value);
    }
    Ok(())
}

fn remove_case_variants(command: &mut Command, reserved: &[&str]) {
    let mut keys: Vec<OsString> = std::env::vars_os().map(|(key, _)| key).collect();
    keys.extend(command.get_envs().map(|(key, _)| key.to_os_string()));
    for key in keys {
        if key.to_str().is_some_and(|key| {
            reserved
                .iter()
                .any(|reserved| reserved.eq_ignore_ascii_case(key))
        }) {
            command.env_remove(key);
        }
    }
    for key in reserved {
        command.env_remove(key);
    }
}

fn is_lower_hex(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};

    struct Resolver(HarnessExpectation);
    impl HarnessResolver for Resolver {
        fn resolve(&self) -> Result<HarnessExpectation, String> {
            Ok(HarnessExpectation {
                path: self.0.path.clone(),
                binary_sha256: self.0.binary_sha256.clone(),
            })
        }
    }

    struct Prober(HarnessCapability);
    impl HarnessProber for Prober {
        fn probe(&self, _path: &Path) -> Result<HarnessCapability, String> {
            Ok(HarnessCapability {
                kind: self.0.kind.clone(),
                protocol_version: self.0.protocol_version,
                build_capability: self.0.build_capability.clone(),
            })
        }
    }

    struct PanicResolver;
    impl HarnessResolver for PanicResolver {
        fn resolve(&self) -> Result<HarnessExpectation, String> {
            panic!("resolver must not run for an invalid owner cadence")
        }
    }

    struct PanicProber;
    impl HarnessProber for PanicProber {
        fn probe(&self, _path: &Path) -> Result<HarnessCapability, String> {
            panic!("probe must not run for an invalid owner cadence")
        }
    }

    fn record(policy: &Path, policy_sha256: String) -> ManagedAgentRecord {
        let mut record = crate::managed_agents::test_support::managed_agent_record(&"a".repeat(64));
        record.heartbeat_preflight = Some(crate::managed_agents::HeartbeatPreflightDesignation {
            policy_file: policy.to_path_buf(),
            policy_sha256,
            heartbeat_interval_seconds: 3_600,
        });
        record
    }

    fn fixture() -> (tempfile::TempDir, PathBuf, ManagedAgentRecord, Resolver) {
        let directory = tempfile::tempdir().expect("tempdir");
        let root = std::fs::canonicalize(directory.path()).expect("canonical tempdir");
        let policy = root.join("policy.json");
        let policy_bytes = serde_json::to_vec(&serde_json::json!({
            "target_agent_pubkey": "a".repeat(64),
            "heartbeat_interval_seconds": 3600,
        }))
        .expect("policy json");
        std::fs::write(&policy, &policy_bytes).expect("write policy");
        let binary = root.join("buzz-acp");
        std::fs::write(&binary, b"exact test binary").expect("write binary");
        std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o700))
            .expect("executable");
        let binary_sha256 = hex::encode(Sha256::digest(b"exact test binary"));
        let resolver = Resolver(HarnessExpectation {
            path: binary,
            binary_sha256,
        });
        let record = record(&policy, hex::encode(Sha256::digest(&policy_bytes)));
        (directory, resolver.0.path.clone(), record, resolver)
    }

    fn exact_prober() -> Prober {
        Prober(HarnessCapability {
            kind: CAPABILITY_KIND.into(),
            protocol_version: CAPABILITY_PROTOCOL_VERSION,
            build_capability: BUILD_CAPABILITY.into(),
        })
    }

    #[test]
    fn capable_exact_binary_is_verified_and_stamped() {
        let (_directory, _binary, record, resolver) = fixture();
        let verified = verify_with(&record, &resolver, &exact_prober())
            .expect("verify")
            .expect("designated");
        assert_eq!(verified.stamp.binary_sha256, resolver.0.binary_sha256);
        assert_eq!(verified.stamp.protocol_version, 1);
    }

    #[test]
    fn old_capability_stub_is_rejected_even_when_hash_matches() {
        let (_directory, _binary, record, resolver) = fixture();
        let old = Prober(HarnessCapability {
            kind: CAPABILITY_KIND.into(),
            protocol_version: 0,
            build_capability: "old-stub".into(),
        });
        assert!(verify_with(&record, &resolver, &old)
            .expect_err("old stub must fail")
            .contains("exact heartbeat-preflight capability"));
    }

    #[test]
    fn symlinked_bundle_binary_is_rejected_before_probe() {
        let (_directory, binary, record, mut resolver) = fixture();
        let link = binary
            .parent()
            .expect("binary parent")
            .join("buzz-acp-link");
        symlink(&binary, &link).expect("symlink");
        resolver.0.path = link;
        assert!(verify_with(&record, &resolver, &exact_prober())
            .expect_err("symlink must fail")
            .contains("symlink"));
    }

    #[test]
    fn mixed_case_ambient_cadence_is_removed_and_exact_value_wins() {
        let (_directory, _binary, record, _resolver) = fixture();
        let mut command = Command::new("ignored");
        command
            .env("buzz_acp_heartbeat_interval", "1")
            .env(HEARTBEAT_INTERVAL_ENV, "2");
        configure_env(&mut command, &record).expect("configure");
        let env: std::collections::BTreeMap<_, _> = command
            .get_envs()
            .map(|(key, value)| (key.to_owned(), value.map(ToOwned::to_owned)))
            .collect();
        assert_eq!(
            env.get(std::ffi::OsStr::new(HEARTBEAT_INTERVAL_ENV)),
            Some(&Some("3600".into()))
        );
        assert_eq!(
            env.get(std::ffi::OsStr::new("buzz_acp_heartbeat_interval")),
            Some(&None)
        );
    }

    #[test]
    fn zero_or_out_of_range_cadence_refuses_before_harness_resolution() {
        for seconds in [0, 86_401] {
            let mut record =
                crate::managed_agents::test_support::managed_agent_record(&"a".repeat(64));
            record.heartbeat_preflight =
                Some(crate::managed_agents::HeartbeatPreflightDesignation {
                    policy_file: "/missing/policy.json".into(),
                    policy_sha256: "a".repeat(64),
                    heartbeat_interval_seconds: seconds,
                });
            assert!(verify_with(&record, &PanicResolver, &PanicProber)
                .expect_err("invalid cadence must prevent spawn")
                .contains("interval must be between"));
        }
    }
}
