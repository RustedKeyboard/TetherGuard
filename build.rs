use flate2::write::GzEncoder;
use flate2::Compression;
use std::env;
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::Command;

struct TargetSpec {
    env_var: &'static str,
    filename: &'static str,
}

const TARGETS: &[TargetSpec] = &[
    TargetSpec {
        env_var: "TETHER_AGENT_TEMPLATE_WINDOWS_X64",
        filename: "tether-agent-windows-x64.exe",
    },
    TargetSpec {
        env_var: "TETHER_AGENT_TEMPLATE_WINDOWS_ARM64",
        filename: "tether-agent-windows-arm64.exe",
    },
    TargetSpec {
        env_var: "TETHER_AGENT_TEMPLATE_WINDOWS_X86",
        filename: "tether-agent-windows-x86.exe",
    },
    TargetSpec {
        env_var: "TETHER_AGENT_TEMPLATE_MACOS_ARM64",
        filename: "tether-agent-macos-arm64",
    },
    TargetSpec {
        env_var: "TETHER_AGENT_TEMPLATE_MACOS_X64",
        filename: "tether-agent-macos-x64",
    },
    TargetSpec {
        env_var: "TETHER_AGENT_TEMPLATE_LINUX_X64",
        filename: "tether-agent-linux-x64",
    },
    TargetSpec {
        env_var: "TETHER_AGENT_TEMPLATE_LINUX_ARM64",
        filename: "tether-agent-linux-arm64",
    },
    TargetSpec {
        env_var: "TETHER_AGENT_TEMPLATE_LINUX_X64_HEADLESS",
        filename: "tether-agent-linux-x64-headless",
    },
    TargetSpec {
        env_var: "TETHER_AGENT_TEMPLATE_LINUX_ARM64_HEADLESS",
        filename: "tether-agent-linux-arm64-headless",
    },
    TargetSpec {
        env_var: "TETHER_AGENT_TEMPLATE_LINUX_X64_MUSL",
        filename: "tether-agent-linux-x64-musl",
    },
    TargetSpec {
        env_var: "TETHER_AGENT_TEMPLATE_LINUX_ARM64_MUSL",
        filename: "tether-agent-linux-arm64-musl",
    },
    TargetSpec {
        env_var: "TETHER_AGENT_TEMPLATE_LINUX_ARMV7_MUSL",
        filename: "tether-agent-linux-armv7-musl",
    },
    TargetSpec {
        env_var: "TETHER_AGENT_TEMPLATE_FREEBSD_X64",
        filename: "tether-agent-freebsd-x64",
    },
];

fn host_target_filename() -> &'static str {
    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let target_arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    let target_env = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();

    match (target_os.as_str(), target_arch.as_str(), target_env.as_str()) {
        ("windows", "aarch64", _) => "tether-agent-windows-arm64.exe",
        ("windows", "x86", _) => "tether-agent-windows-x86.exe",
        ("windows", _, _) => "tether-agent-windows-x64.exe",
        ("macos", "x86_64", _) => "tether-agent-macos-x64",
        ("macos", _, _) => "tether-agent-macos-arm64",
        ("freebsd", _, _) => "tether-agent-freebsd-x64",
        ("linux", "arm", _) => "tether-agent-linux-armv7-musl",
        ("linux", "aarch64", "musl") => "tether-agent-linux-arm64-musl",
        ("linux", "aarch64", _) => "tether-agent-linux-arm64",
        ("linux", _, "musl") => "tether-agent-linux-x64-musl",
        _ => "tether-agent-linux-x64",
    }
}

fn compress_file_to_gz(src: &Path, dest_gz: &Path, compression: Compression) {
    let mut input = File::open(src)
        .unwrap_or_else(|e| panic!("Failed to open template '{}': {}", src.display(), e));
    let out_file = File::create(dest_gz)
        .unwrap_or_else(|e| panic!("Failed to create '{}': {}", dest_gz.display(), e));
    let mut encoder = GzEncoder::new(out_file, compression);
    io::copy(&mut input, &mut encoder).unwrap_or_else(|e| {
        panic!(
            "Failed to gzip-compress '{}' -> '{}': {}",
            src.display(),
            dest_gz.display(),
            e
        )
    });
    let mut finished = encoder
        .finish()
        .unwrap_or_else(|e| panic!("Failed to finalize gzip '{}': {}", dest_gz.display(), e));
    finished
        .flush()
        .unwrap_or_else(|e| panic!("Failed to flush '{}': {}", dest_gz.display(), e));
}

fn copy_and_compress_or_empty(
    env_var: &str,
    legacy_env: Option<&str>,
    dest_gz: &Path,
    compression: Compression,
) -> bool {
    let chosen = env::var(env_var)
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            legacy_env.and_then(|k| env::var(k).ok().filter(|s| !s.trim().is_empty()))
        });

    if let Some(override_path) = chosen {
        let src = PathBuf::from(&override_path);
        println!("cargo:rerun-if-changed={}", src.display());
        if override_path.ends_with(".gz") {
            fs::copy(&src, dest_gz).unwrap_or_else(|e| {
                panic!(
                    "Failed to copy pre-compressed {} ('{}') to '{}': {}",
                    env_var,
                    src.display(),
                    dest_gz.display(),
                    e
                )
            });
        } else {
            compress_file_to_gz(&src, dest_gz, compression);
        }
        return true;
    }

    fs::write(dest_gz, &[]).unwrap_or_else(|e| {
        panic!(
            "Failed to create empty sentinel template '{}': {}",
            dest_gz.display(),
            e
        )
    });
    false
}

fn build_host_agent_template(
    manifest_dir: &Path,
    profile: &str,
    dest_gz: &Path,
    compression: Compression,
) {
    let cargo = env::var("CARGO").unwrap_or_else(|_| "cargo".to_string());
    let agent_target_dir = manifest_dir.join("target").join("agent-template");

    let mut cmd = Command::new(cargo);
    cmd.arg("build")
        .arg("--manifest-path")
        .arg(manifest_dir.join("tether-agent").join("Cargo.toml"))
        .arg("--target-dir")
        .arg(&agent_target_dir);

    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let target_env = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    if target_os == "freebsd" || target_env == "musl" {
        cmd.arg("--no-default-features");
    }

    let profile_dir = if profile == "release" {
        cmd.arg("--release");
        "release"
    } else {
        "debug"
    };

    let status = cmd
        .status()
        .expect("Failed to invoke cargo to build embedded tether-agent template");
    if !status.success() {
        panic!(
            "Building embedded tether-agent template failed with status: {}",
            status
        );
    }

    let exe_name = if target_os == "windows" {
        "tether-agent.exe"
    } else {
        "tether-agent"
    };
    let built_path = agent_target_dir.join(profile_dir).join(exe_name);
    compress_file_to_gz(&built_path, dest_gz, compression);
}

fn push_res_entry(out: &mut Vec<u8>, res_type: u16, res_id: u16, data: &[u8]) {
    let data_size = data.len() as u32;
    let header_size: u32 = 32;
    out.extend_from_slice(&data_size.to_le_bytes());
    out.extend_from_slice(&header_size.to_le_bytes());
    out.extend_from_slice(&0xFFFFu16.to_le_bytes());
    out.extend_from_slice(&res_type.to_le_bytes());
    out.extend_from_slice(&0xFFFFu16.to_le_bytes());
    out.extend_from_slice(&res_id.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0x0030u16.to_le_bytes());
    out.extend_from_slice(&0x0409u16.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(data);
    while out.len() % 4 != 0 {
        out.push(0);
    }
}

fn embed_windows_icon(manifest_dir: &Path, out_dir: &Path) {
    let ico_path = manifest_dir.join("assets").join("tether.ico");
    println!("cargo:rerun-if-changed={}", ico_path.display());
    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let target_env = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    if target_os != "windows" || target_env != "msvc" || !ico_path.exists() {
        return;
    }

    let ico = fs::read(&ico_path)
        .unwrap_or_else(|e| panic!("Failed to read icon '{}': {}", ico_path.display(), e));
    assert!(ico.len() >= 6, "Invalid .ico file: too short");
    let count = u16::from_le_bytes([ico[4], ico[5]]) as usize;
    assert!(count > 0 && ico.len() >= 6 + count * 16, "Invalid .ico header");

    let mut res = Vec::with_capacity(ico.len() + 256);
    res.extend_from_slice(&0u32.to_le_bytes());
    res.extend_from_slice(&32u32.to_le_bytes());
    res.extend_from_slice(&0xFFFFu16.to_le_bytes());
    res.extend_from_slice(&0u16.to_le_bytes());
    res.extend_from_slice(&0xFFFFu16.to_le_bytes());
    res.extend_from_slice(&0u16.to_le_bytes());
    res.extend_from_slice(&0u32.to_le_bytes());
    res.extend_from_slice(&0u16.to_le_bytes());
    res.extend_from_slice(&0u16.to_le_bytes());
    res.extend_from_slice(&0u32.to_le_bytes());
    res.extend_from_slice(&0u32.to_le_bytes());

    let mut group_dir = Vec::with_capacity(6 + count * 14);
    group_dir.extend_from_slice(&ico[0..6]);

    for i in 0..count {
        let entry_off = 6 + i * 16;
        let bytes_in_res = u32::from_le_bytes([
            ico[entry_off + 8],
            ico[entry_off + 9],
            ico[entry_off + 10],
            ico[entry_off + 11],
        ]) as usize;
        let img_off = u32::from_le_bytes([
            ico[entry_off + 12],
            ico[entry_off + 13],
            ico[entry_off + 14],
            ico[entry_off + 15],
        ]) as usize;
        let icon_id = (i + 1) as u16;
        let img = &ico[img_off..img_off + bytes_in_res];
        push_res_entry(&mut res, 3, icon_id, img);
        group_dir.extend_from_slice(&ico[entry_off..entry_off + 12]);
        group_dir.extend_from_slice(&icon_id.to_le_bytes());
    }
    push_res_entry(&mut res, 14, 1, &group_dir);

    let res_path = out_dir.join("tether_server_icon.res");
    fs::write(&res_path, res)
        .unwrap_or_else(|e| panic!("Failed to write '{}': {}", res_path.display(), e));
    println!("cargo:rustc-link-arg-bins={}", res_path.display());
}

fn main() {
    println!("cargo:rerun-if-env-changed=TETHER_AGENT_TEMPLATE");
    for spec in TARGETS {
        println!("cargo:rerun-if-env-changed={}", spec.env_var);
    }
    println!("cargo:rerun-if-changed=tether-agent/Cargo.toml");
    println!("cargo:rerun-if-changed=tether-agent/build.rs");
    println!("cargo:rerun-if-changed=tether-agent/src");
    println!("cargo:rerun-if-changed=crates/tether-core/Cargo.toml");
    println!("cargo:rerun-if-changed=crates/tether-core/src");

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR not set"));
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    embed_windows_icon(&manifest_dir, &out_dir);
    let profile = env::var("PROFILE").unwrap_or_else(|_| "debug".to_string());
    let compression = if profile == "release" {
        Compression::best()
    } else {
        Compression::fast()
    };

    let host_file = host_target_filename();
    let mut host_provided = false;

    for spec in TARGETS {
        let dest_gz = out_dir.join(format!("{}.gz", spec.filename));
        let legacy = if spec.filename == host_file {
            Some("TETHER_AGENT_TEMPLATE")
        } else {
            None
        };
        let provided = copy_and_compress_or_empty(spec.env_var, legacy, &dest_gz, compression);
        if spec.filename == host_file {
            host_provided = provided;
        }
    }

    if !host_provided {
        let host_dest_gz = out_dir.join(format!("{}.gz", host_file));
        build_host_agent_template(&manifest_dir, &profile, &host_dest_gz, compression);
    }
}
