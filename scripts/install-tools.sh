#!/usr/bin/env bash
set -euo pipefail

# SHA256 của bản linux/amd64; Renovate cập nhật cùng lúc với version.
# renovate: datasource=github-release-attachments depName=chainguard-dev/apko
APKO_VERSION="v1.4.4"
APKO_SHA256="dbd9e8f416903b2d896497c51f3217259d03ecb45c997254cedca5274e8671db"
# renovate: datasource=github-release-attachments depName=chainguard-dev/melange
MELANGE_VERSION="v0.59.1"
MELANGE_SHA256="90f76f3e5fcb90ddc4c932ad352982bda98d58001d2bcccb982dd7fb2e608a1f"

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
install_dir="${1:-${repo_root}/.tools/bin}"
machine="$(uname -m)"

case "${machine}" in
  x86_64)
    release_arch="amd64"
    ;;
  *)
    echo "unsupported host architecture: ${machine}" >&2
    exit 1
    ;;
esac

tmp_dir="$(mktemp -d)"
trap 'rm -rf "${tmp_dir}"' EXIT
mkdir -p "${install_dir}"

install_release() {
  local project="$1"
  local version="${2#v}"
  local expected_sha256="$3"
  local archive="${project}_${version}_linux_${release_arch}.tar.gz"
  local url="https://github.com/chainguard-dev/${project}/releases/download/v${version}/${archive}"

  curl --fail --location --silent --show-error "${url}" --output "${tmp_dir}/${archive}"
  printf '%s  %s\n' "${expected_sha256}" "${tmp_dir}/${archive}" | sha256sum --check --status
  tar -xzf "${tmp_dir}/${archive}" -C "${tmp_dir}"
  install -m 0755 "${tmp_dir}/${project}_${version}_linux_${release_arch}/${project}" "${install_dir}/${project}"
}

install_release apko "${APKO_VERSION}" "${APKO_SHA256}"
install_release melange "${MELANGE_VERSION}" "${MELANGE_SHA256}"

"${install_dir}/apko" version
"${install_dir}/melange" version
