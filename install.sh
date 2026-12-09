#!/usr/bin/env bash
set -euo pipefail

# ShellMind Cage (smc) — Tag-Pinned, SHA256-Verified Installer (Linux & macOS)
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/qira-dev/ShellMind-Cage/main/install.sh | bash
#   SMC_VERSION=v5.0.0 curl -fsSL https://raw.githubusercontent.com/qira-dev/ShellMind-Cage/main/install.sh | bash

REPO="qira-dev/ShellMind-Cage"
VERSION="${SMC_VERSION:-v5.0.0}"
INSTALL_DIR="${SMC_INSTALL_DIR:-$HOME/.local/bin}"

OS="$(uname -s)"
ARCH="$(uname -m)"

case "${OS}:${ARCH}" in
  Linux:x86_64|Linux:amd64)
    ASSET="smc-linux-x86_64.tar.gz"
    ;;
  Darwin:arm64|Darwin:aarch64)
    ASSET="smc-macos-aarch64.tar.gz"
    ;;
  *)
    echo "Unsupported prebuilt target: ${OS}/${ARCH}. Install from source with:" >&2
    echo "  cargo install --git https://github.com/${REPO}.git --locked" >&2
    exit 1
    ;;
esac

BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

echo "Downloading ShellMind Cage ${VERSION} (${ASSET})..."
curl -fsSL "${BASE_URL}/${ASSET}" -o "${TMP_DIR}/${ASSET}"
curl -fsSL "${BASE_URL}/SHA256SUMS.txt" -o "${TMP_DIR}/SHA256SUMS.txt"

EXPECTED_SHA="$(grep "  ${ASSET}\$" "${TMP_DIR}/SHA256SUMS.txt" | awk '{print $1}')"
if [[ -z "${EXPECTED_SHA}" ]]; then
  echo "ERROR: could not find checksum for ${ASSET} in SHA256SUMS.txt" >&2
  exit 1
fi

if command -v sha256sum >/dev/null 2>&1; then
  ACTUAL_SHA="$(sha256sum "${TMP_DIR}/${ASSET}" | awk '{print $1}')"
elif command -v shasum >/dev/null 2>&1; then
  ACTUAL_SHA="$(shasum -a 256 "${TMP_DIR}/${ASSET}" | awk '{print $1}')"
else
  echo "ERROR: neither sha256sum nor shasum found for SHA256 verification" >&2
  exit 1
fi

if [[ "${EXPECTED_SHA}" != "${ACTUAL_SHA}" ]]; then
  echo "ERROR: SHA256 mismatch for ${ASSET}!" >&2
  echo "  expected: ${EXPECTED_SHA}" >&2
  echo "  actual:   ${ACTUAL_SHA}" >&2
  exit 1
fi
echo "SHA256 verified: ${ACTUAL_SHA}"

tar -xzf "${TMP_DIR}/${ASSET}" -C "${TMP_DIR}"
mkdir -p "${INSTALL_DIR}"
install -m 0755 "${TMP_DIR}/smc" "${INSTALL_DIR}/smc"
ln -sf "${INSTALL_DIR}/smc" "${INSTALL_DIR}/shellmind-cage"

echo "Installed smc -> ${INSTALL_DIR}/smc"
if [[ ":${PATH}:" != *":${INSTALL_DIR}:"* ]]; then
  echo "Add ${INSTALL_DIR} to your PATH:"
  echo "  export PATH=\"${INSTALL_DIR}:\$PATH\""
fi
"${INSTALL_DIR}/smc" --version
