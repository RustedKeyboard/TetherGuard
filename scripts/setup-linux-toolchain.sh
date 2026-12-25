#!/usr/bin/env bash
# TetherGuard Linux Toolchain Setup Script (Ubuntu / Debian, WSL2, or Docker)
# Installs all native & ARM64 cross-compilation dependencies matching .github/workflows/ci.yml
# and .github/workflows/build-release.yml.

set -euo pipefail

DRY_RUN=0
CHECK_ONLY=0
SKIP_ARM64_CROSS=0

usage() {
    cat <<'EOF'
Usage: setup-linux-toolchain.sh [--dry-run] [--check-only] [--skip-arm64-cross]

Options:
  --dry-run           Print commands without modifying the system
  --check-only        Audit installed dependencies and exit without installing
  --skip-arm64-cross  Skip installing gcc-aarch64-linux-gnu cross-compiler packages
  -h, --help          Show this help text
EOF
}

for arg in "$@"; do
    case "$arg" in
        --dry-run)
            DRY_RUN=1
            ;;
        --check-only)
            CHECK_ONLY=1
            ;;
        --skip-arm64-cross)
            SKIP_ARM64_CROSS=1
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "Unknown option: $arg" >&2
            usage >&2
            exit 2
            ;;
    esac
done

APT_PACKAGES=(
    pkg-config
    build-essential
    nasm
    clang
    llvm
    libclang-dev
    curl
    git
    ca-certificates
    libxcb1-dev
    libxcb-randr0-dev
    libxcb-shm0-dev
    libdbus-1-dev
    libxdo-dev
    libxkbcommon-dev
    libpipewire-0.3-dev
    libwayland-dev
    libgbm-dev
    libdrm-dev
    libegl-dev
    libgl-dev
    libgles-dev
)

ARM64_CROSS_PACKAGES=(
    gcc-aarch64-linux-gnu
    g++-aarch64-linux-gnu
    binutils-aarch64-linux-gnu
)

# Determine user for rustup/cargo so running via sudo doesn't trap Rust in /root.
if [ "${EUID}" -eq 0 ] && [ -n "${SUDO_USER:-}" ] && [ "${SUDO_USER}" != "root" ]; then
    TARGET_USER="${SUDO_USER}"
    TARGET_HOME="$(getent passwd "${TARGET_USER}" | cut -d: -f6)"
else
    TARGET_USER="$(id -un)"
    TARGET_HOME="${HOME}"
fi

run_cmd() {
    if [ "${DRY_RUN}" -eq 1 ]; then
        echo "[DRY-RUN] $*"
    else
        echo "[RUN] $*"
        "$@"
    fi
}

run_apt() {
    if [ "${EUID}" -eq 0 ]; then
        run_cmd "$@"
    elif command -v sudo >/dev/null 2>&1; then
        run_cmd sudo "$@"
    else
        echo "[ERROR] Root privileges or sudo are required to run: $*" >&2
        exit 1
    fi
}

run_as_target() {
    local cmd_str="$1"
    if [ "${DRY_RUN}" -eq 1 ]; then
        echo "[DRY-RUN] (as ${TARGET_USER}) ${cmd_str}"
        return 0
    fi
    if [ "${EUID}" -eq 0 ] && [ "${TARGET_USER}" != "root" ]; then
        sudo -u "${TARGET_USER}" -H env "PATH=${TARGET_HOME}/.cargo/bin:${PATH}" bash -c "${cmd_str}"
    else
        env "PATH=${TARGET_HOME}/.cargo/bin:${PATH}" bash -c "${cmd_str}"
    fi
}

check_pkg() {
    dpkg -s "$1" >/dev/null 2>&1
}

check_target_user_cmd() {
    local bin="$1"
    if [ -x "${TARGET_HOME}/.cargo/bin/${bin}" ] || command -v "${bin}" >/dev/null 2>&1; then
        return 0
    fi
    return 1
}

print_audit() {
    local missing=0
    echo ""
    echo "=== TetherGuard Linux Toolchain Status (user: ${TARGET_USER}) ==="

    local missing_pkgs=()
    for pkg in "${APT_PACKAGES[@]}"; do
        if check_pkg "$pkg"; then
            printf "  [OK]      apt:%s\n" "$pkg"
        else
            printf "  [MISSING] apt:%s\n" "$pkg"
            missing_pkgs+=("$pkg")
            missing=$((missing + 1))
        fi
    done

    if [ "${SKIP_ARM64_CROSS}" -eq 0 ]; then
        for pkg in "${ARM64_CROSS_PACKAGES[@]}"; do
            if check_pkg "$pkg"; then
                printf "  [OK]      apt:%s\n" "$pkg"
            else
                printf "  [MISSING] apt:%s\n" "$pkg"
                missing_pkgs+=("$pkg")
                missing=$((missing + 1))
            fi
        done
    fi

    if check_target_user_cmd rustup; then
        printf "  [OK]      rustup\n"
        local installed_targets=""
        if [ "${EUID}" -eq 0 ] && [ "${TARGET_USER}" != "root" ]; then
            installed_targets="$(sudo -u "${TARGET_USER}" -H env "PATH=${TARGET_HOME}/.cargo/bin:${PATH}" rustup target list --installed 2>/dev/null || true)"
        else
            installed_targets="$(env "PATH=${TARGET_HOME}/.cargo/bin:${PATH}" rustup target list --installed 2>/dev/null || true)"
        fi
        for t in x86_64-unknown-linux-gnu aarch64-unknown-linux-gnu; do
            if printf '%s\n' "${installed_targets}" | grep -qx "$t"; then
                printf "  [OK]      target:%s\n" "$t"
            else
                printf "  [MISSING] target:%s\n" "$t"
                missing=$((missing + 1))
            fi
        done
    else
        printf "  [MISSING] rustup\n"
        printf "  [MISSING] target:x86_64-unknown-linux-gnu\n"
        printf "  [MISSING] target:aarch64-unknown-linux-gnu\n"
        missing=$((missing + 3))
    fi

    if check_target_user_cmd cargo-zigbuild; then
        printf "  [OK]      cargo-zigbuild\n"
    else
        printf "  [MISSING] cargo-zigbuild\n"
        missing=$((missing + 1))
    fi

    if [ "${missing}" -eq 0 ]; then
        echo "Result: ALL Linux toolchain components are ready."
    else
        echo "Result: ${missing} component(s) missing."
    fi
}

if [ "${CHECK_ONLY}" -eq 1 ]; then
    print_audit
    exit 0
fi

if ! command -v apt-get >/dev/null 2>&1; then
    echo "[ERROR] apt-get not found. This script supports Ubuntu/Debian environments." >&2
    exit 1
fi

ALL_PACKAGES=("${APT_PACKAGES[@]}")
if [ "${SKIP_ARM64_CROSS}" -eq 0 ]; then
    ALL_PACKAGES+=("${ARM64_CROSS_PACKAGES[@]}")
fi

echo "[*] Installing Ubuntu/Debian build dependencies..."
run_apt env DEBIAN_FRONTEND=noninteractive apt-get update
run_apt env DEBIAN_FRONTEND=noninteractive apt-get install -y "${ALL_PACKAGES[@]}"

echo "[*] Ensuring Rust toolchain (stable) for user '${TARGET_USER}'..."
if ! check_target_user_cmd rustup; then
    run_as_target "curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --default-toolchain stable --profile default"
else
    run_as_target "rustup toolchain install stable"
fi

echo "[*] Adding Linux Rust targets..."
if [ "${SKIP_ARM64_CROSS}" -eq 0 ]; then
    run_as_target "rustup target add x86_64-unknown-linux-gnu aarch64-unknown-linux-gnu"
else
    run_as_target "rustup target add x86_64-unknown-linux-gnu"
fi

echo "[*] Ensuring cargo-zigbuild is installed..."
if ! check_target_user_cmd cargo-zigbuild; then
    run_as_target "cargo install --locked cargo-zigbuild"
fi

print_audit
echo ""
echo "Example Linux builds:"
echo "  cargo build --release -p guard-agent"
echo "  cargo build --release -p guard-server"
echo "  # Cross-compile ARM64 (requires arm64 dev sysroot or Docker buildx):"
echo "  CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc cargo build --release --target aarch64-unknown-linux-gnu -p guard-agent"
