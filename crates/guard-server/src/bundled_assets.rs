//! Embedded default configs, lockdown scripts, and deployment documentation.
//!
//! All loose support files (`config/*`, `scripts/*`, `DEPLOYMENT.md`) are compiled directly into
//! the single `guard-server` binary so releases never require a `.zip` or `.tar.gz` wrapper.
//! On first run, `materialize_bundled_files` writes any missing files into `data_dir` without
//! overwriting user-edited files.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

pub const DEFAULT_CONFIG_TOML: &str = include_str!("../../../config/config.example.toml");
pub const DEFAULT_POLICY_JSON: &str = include_str!("../../../config/policy.example.json");
pub const DEFAULT_RULES_TOML: &str = include_str!("../../../config/rules.example.toml");
pub const WINDOWS_LOCKDOWN_PS1: &str = include_str!("../../../scripts/windows-lockdown.ps1");
pub const LINUX_LOCKDOWN_SH: &str = include_str!("../../../scripts/linux-lockdown.sh");
pub const MACOS_LOCKDOWN_SH: &str = include_str!("../../../scripts/macos-lockdown.sh");
pub const DEPLOYMENT_MD: &str = include_str!("../../../DEPLOYMENT.md");

pub struct BundledAsset {
    pub rel_path: &'static str,
    pub contents: &'static str,
    pub executable: bool,
}

pub const BUNDLED_ASSETS: &[BundledAsset] = &[
    BundledAsset {
        rel_path: "config/config.example.toml",
        contents: DEFAULT_CONFIG_TOML,
        executable: false,
    },
    BundledAsset {
        rel_path: "config/policy.example.json",
        contents: DEFAULT_POLICY_JSON,
        executable: false,
    },
    BundledAsset {
        rel_path: "config/rules.example.toml",
        contents: DEFAULT_RULES_TOML,
        executable: false,
    },
    BundledAsset {
        rel_path: "scripts/windows-lockdown.ps1",
        contents: WINDOWS_LOCKDOWN_PS1,
        executable: false,
    },
    BundledAsset {
        rel_path: "scripts/linux-lockdown.sh",
        contents: LINUX_LOCKDOWN_SH,
        executable: true,
    },
    BundledAsset {
        rel_path: "scripts/macos-lockdown.sh",
        contents: MACOS_LOCKDOWN_SH,
        executable: true,
    },
    BundledAsset {
        rel_path: "DEPLOYMENT.md",
        contents: DEPLOYMENT_MD,
        executable: false,
    },
];

/// Write any missing bundled support files into `data_dir` without overwriting existing files.
/// Returns the paths of newly materialized files.
pub fn materialize_bundled_files(data_dir: &Path) -> io::Result<Vec<PathBuf>> {
    let mut created = Vec::new();
    for asset in BUNDLED_ASSETS {
        let dest = data_dir.join(asset.rel_path);
        if dest.exists() {
            continue;
        }
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&dest, asset.contents.as_bytes())?;
        #[cfg(unix)]
        if asset.executable {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = fs::metadata(&dest)?.permissions();
            perms.set_mode(0o755);
            fs::set_permissions(&dest, perms)?;
        }
        created.push(dest);
    }
    Ok(created)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ServerConfig;
    use guard_policy::{PolicyDocument, RulesDocument};

    #[test]
    fn embedded_configs_parse_cleanly() {
        let cfg = ServerConfig::from_toml_str(DEFAULT_CONFIG_TOML)
            .expect("embedded config.example.toml must parse and validate");
        assert_eq!(cfg.schema_version, 1);

        let policy = PolicyDocument::from_json_str(DEFAULT_POLICY_JSON)
            .expect("embedded policy.example.json must parse");
        assert!(!policy.profiles.is_empty());

        let rules = RulesDocument::from_toml_str(DEFAULT_RULES_TOML)
            .expect("embedded rules.example.toml must parse");
        assert!(!rules.rules.is_empty());

        assert!(!WINDOWS_LOCKDOWN_PS1.trim().is_empty());
        assert!(!LINUX_LOCKDOWN_SH.trim().is_empty());
        assert!(!MACOS_LOCKDOWN_SH.trim().is_empty());
        assert!(!DEPLOYMENT_MD.trim().is_empty());
    }

    #[test]
    fn materialize_bundled_files_creates_once_and_preserves_user_edits() {
        let dir = std::env::temp_dir().join(format!(
            "tetherguard-bundled-assets-{}",
            uuid::Uuid::new_v4()
        ));
        let created = materialize_bundled_files(&dir).expect("first materialization should succeed");
        assert_eq!(created.len(), BUNDLED_ASSETS.len());

        for asset in BUNDLED_ASSETS {
            let path = dir.join(asset.rel_path);
            let on_disk = fs::read_to_string(&path).expect("materialized file should be readable");
            assert_eq!(on_disk, asset.contents, "mismatch for {}", asset.rel_path);
        }

        let edited_path = dir.join("config/rules.example.toml");
        fs::write(&edited_path, "# custom user edit\n").expect("write custom edit");

        let second =
            materialize_bundled_files(&dir).expect("second materialization should succeed");
        assert!(second.is_empty(), "existing files must not be recreated");
        assert_eq!(
            fs::read_to_string(&edited_path).expect("read edited file"),
            "# custom user edit\n"
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
