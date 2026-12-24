#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
grype_bin="${GRYPE_BIN:-${repo_root}/.tools/bin/grype}"
report_dir="${REPORT_DIR:-${repo_root}/dist/security}"

test -x "${grype_bin}"
mkdir -p "${report_dir}"

# Keep JSON evidence, but also show the findings in the Actions log on failure.
scan_report() {
  local report="$1"
  shift
  local status=0
  "${grype_bin}" "$@" --output json > "${report}" || status=$?
  if [ "${status}" -ne 0 ]; then
    echo "Grype failed (exit ${status}); report: ${report}" >&2
    if [ -s "${report}" ]; then
      jq -r '
        ["PACKAGE", "VERSION", "VULNERABILITY", "SEVERITY", "FIX"],
        (.matches[]? | [
          .artifact.name, .artifact.version, .vulnerability.id,
          .vulnerability.severity,
          ((.vulnerability.fix.versions // []) | join(","))
        ]) | @tsv
      ' "${report}" >&2 || true
    fi
  fi
  return "${status}"
}

scan_report "${report_dir}/alpine-components.json" \
  "purl:${repo_root}/security/alpine-runtime.purls" \
  --distro alpine:3.24 \
  --only-fixed \
  --fail-on negligible

# Lớp kiểm tra thứ hai bằng Trivy: Trivy không nhận ra OS `baseless`, nên đọc
# SBOM CycloneDX khai báo các gói upstream như gói Alpine.
trivy_bin="${TRIVY_BIN:-${repo_root}/.tools/bin/trivy}"
if [ -x "${trivy_bin}" ]; then
  python3 "${repo_root}/scripts/make-trivy-sbom.py" \
    "${repo_root}/security/alpine-runtime.purls" "${report_dir}/alpine-runtime.cdx.json"
  "${trivy_bin}" sbom --exit-code 1 --ignore-unfixed \
    --severity UNKNOWN,LOW,MEDIUM,HIGH,CRITICAL \
    --format json --output "${report_dir}/alpine-components.trivy.json" \
    "${report_dir}/alpine-runtime.cdx.json"
fi

# No --only-fixed or --fail-on here: --only-fixed would also hide the findings
# that VEX must cover, so the script below applies both rules itself.
scan_report "${report_dir}/glibc.json" \
  "sbom:${repo_root}/security/glibc.cdx.json" \
  --vex "${repo_root}/security/glibc.openvex.json"

python3 - "${report_dir}/glibc.json" <<'PY'
import json
import sys

expected = {
    "CVE-2010-4756",
    "CVE-2019-1010022",
    "CVE-2019-1010023",
    "CVE-2019-1010024",
    "CVE-2019-1010025",
    "CVE-2026-0861",
    "CVE-2026-18374",
    "CVE-2026-19499",
    "CVE-2026-19542",
    "CVE-2026-77117",
    "CVE-2026-80489",
    "CVE-2026-84243",
    "CVE-2026-115819",
    "CVE-2026-100290",
    "CVE-2026-8674",
    "CVE-2026-86805",
    "CVE-2026-89092",
    "CVE-2026-95818",
    "CVE-2026-97399",
}

with open(sys.argv[1], encoding="utf-8") as stream:
    report = json.load(stream)

fixable = set()
unfixed = set()
for match in report.get("matches", []):
    vulnerability = match["vulnerability"]
    fixed = vulnerability.get("fix", {}).get("state") == "fixed"
    (fixable if fixed else unfixed).add(vulnerability["id"])
suppressed = {
    match["vulnerability"]["id"] for match in report.get("ignoredMatches", [])
}

if unfixed:
    print(f"::warning::glibc vulnerabilities without a known fix: {sorted(unfixed)}")
if fixable:
    raise SystemExit(f"glibc vulnerabilities with a fix: {sorted(fixable)}")
if not expected.issubset(suppressed):
    missing = sorted(expected - suppressed)
    raise SystemExit(f"glibc VEX was not applied to: {missing}")

print(f"glibc scan passed; {len(suppressed)} findings have explicit VEX statements")
PY

