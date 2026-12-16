#!/usr/bin/env python3
"""Giữ phiên bản gói Alpine upstream ở một nơi duy nhất và tự bump lên bản mới nhất.

Nguồn sự thật: security/upstream.lock.json. Lệnh:

  check   (offline) kiểm tra lock khớp melange/*.yaml, security/alpine-runtime.purls
          và security/distro.json. Dùng trong CI và unit test.
  update  tải APKINDEX của Alpine và lấy commit mới nhất của nhánh glibc, nâng lock
          lên bản mới nhất rồi đồng bộ mọi nơi.

Ánh xạ gói Baseless:
  ca-certificates-bundle -> baseless-ca-certificates  (version/epoch lấy từ upstream)
  tzdata                 -> baseless-tzdata           (version/epoch lấy từ upstream)
  các gói còn lại        -> baseless-debug-tools      (version = busybox, epoch tăng dần)
"""
from __future__ import annotations

import argparse
import io
import json
import pathlib
import copy
import re
import subprocess
import sys
import tarfile
import urllib.request

LOCK = "security/upstream.lock.json"
GLIBC_YAML = "melange/baseless-glibc.yaml"
GLIBC_CDX = "security/glibc.cdx.json"
GLIBC_NAME = "baseless-glibc"
GLIBC_SUBPACKAGES = ("baseless-glibc-dev", "baseless-glibc-utils", "baseless-glibc-gconv")
COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")
PURLS = "security/alpine-runtime.purls"
DISTRO = "security/distro.json"
MELANGE = {
    "ca-certificates-bundle": "melange/baseless-ca-certificates.yaml",
    "tzdata": "melange/baseless-tzdata.yaml",
}
DEBUG_YAML = "melange/baseless-debug-tools.yaml"
BASELESS_NAME = {
    "ca-certificates-bundle": "baseless-ca-certificates",
    "tzdata": "baseless-tzdata",
}
DEBUG_NAME = "baseless-debug-tools"
VERSION_RE = re.compile(r"^[0-9][0-9A-Za-z._]*-r[0-9]+$")


class UpdateError(Exception):
    pass


def split_version(version: str) -> tuple[str, int]:
    base, _, rel = version.rpartition("-r")
    if not base or not rel.isdigit():
        raise UpdateError(f"invalid APK version: {version}")
    return base, int(rel)


def read_lock(root: pathlib.Path) -> dict:
    lock = json.loads((root / LOCK).read_text(encoding="utf-8"))
    for name, version in lock["packages"].items():
        if not VERSION_RE.match(version):
            raise UpdateError(f"invalid version for {name}: {version}")
    glibc = lock.get("glibc")
    if glibc is not None and not COMMIT_RE.match(glibc.get("commit", "")):
        raise UpdateError(f"invalid glibc commit in lock: {glibc.get('commit')}")
    return lock


def write_lock(root: pathlib.Path, lock: dict) -> None:
    (root / LOCK).write_text(json.dumps(lock, indent=2) + "\n", encoding="utf-8")


def runtime_packages(lock: dict) -> dict[str, str]:
    build_only = set(lock.get("build_only", []))
    return {n: v for n, v in lock["packages"].items() if n not in build_only}


def render_purls(lock: dict) -> str:
    distro = lock["alpine"]["release"]
    return "".join(
        f"pkg:apk/{n}@{v}?distro=alpine-{distro}\n" for n, v in runtime_packages(lock).items()
    )


def yaml_scalar(text: str, key: str) -> str:
    match = re.search(rf'^  {key}: "?([^"\n]+)"?\s*$', text, re.M)
    if not match:
        raise UpdateError(f"missing package.{key}")
    return match.group(1)


def yaml_set_package(text: str, version: str, epoch: int) -> str:
    text, n1 = re.subn(r'^(  version: )"[^"\n]*"', rf'\g<1>"{version}"', text, count=1, flags=re.M)
    text, n2 = re.subn(r"^(  epoch: )\d+", rf"\g<1>{epoch}", text, count=1, flags=re.M)
    if not (n1 and n2):
        raise UpdateError("cannot rewrite package version/epoch")
    return text


def yaml_set_pin(text: str, name: str, version: str) -> str:
    pattern = rf"^(\s+- {re.escape(name)}=)\S+$"
    text, count = re.subn(pattern, rf"\g<1>{version}", text, flags=re.M)
    if count != 1:
        raise UpdateError(f"expected exactly one pin for {name}, found {count}")
    return text


def yaml_expected_commit(text: str) -> str | None:
    match = re.search(r"^\s+expected-commit: ([0-9a-f]{40})\s*$", text, re.M)
    return match.group(1) if match else None


def yaml_set_expected_commit(text: str, commit: str) -> str:
    text, count = re.subn(
        r"^(\s+expected-commit: )[0-9a-f]{40}", rf"\g<1>{commit}", text, count=1, flags=re.M
    )
    if count != 1:
        raise UpdateError("cannot rewrite expected-commit")
    return text


def yaml_pin(text: str, name: str) -> str | None:
    match = re.search(rf"^\s+- {re.escape(name)}=(\S+)$", text, re.M)
    return match.group(1) if match else None


def debug_version(root: pathlib.Path) -> str:
    text = (root / DEBUG_YAML).read_text(encoding="utf-8")
    return f"{yaml_scalar(text, 'version')}-r{yaml_scalar(text, 'epoch')}"


def check(root: pathlib.Path) -> list[str]:
    problems: list[str] = []
    lock = read_lock(root)
    packages = lock["packages"]
    if (root / PURLS).read_text(encoding="utf-8") != render_purls(lock):
        problems.append(f"{PURLS} differs from the lock; run update-upstream.py update")
    registry = {
        p["name"]: p for p in json.loads((root / DISTRO).read_text(encoding="utf-8"))["packages"]
    }
    debug_text = (root / DEBUG_YAML).read_text(encoding="utf-8")
    for name, version in packages.items():
        pin = yaml_pin(debug_text, name)
        if name in MELANGE:
            text = (root / MELANGE[name]).read_text(encoding="utf-8")
            pin = yaml_pin(text, name)
            own = f"{yaml_scalar(text, 'version')}-r{yaml_scalar(text, 'epoch')}"
            if own != version:
                problems.append(f"{MELANGE[name]}: package version {own} != lock {version}")
            if registry[BASELESS_NAME[name]]["current_version"] != version:
                problems.append(f"{DISTRO}: {BASELESS_NAME[name]} current_version != {version}")
        elif pin is None:
            problems.append(f"{DEBUG_YAML}: {name} is not pinned")
        if pin is not None and pin != version:
            problems.append(f"pin for {name} is {pin}, lock has {version}")
    if registry[DEBUG_NAME]["current_version"] != debug_version(root):
        problems.append(f"{DISTRO}: {DEBUG_NAME} current_version != {debug_version(root)}")
    if "glibc" in lock:
        problems.extend(check_glibc(root, lock, registry))
    return problems


def check_glibc(root: pathlib.Path, lock: dict, registry: dict[str, dict]) -> list[str]:
    problems: list[str] = []
    commit = lock["glibc"]["commit"]
    text = (root / GLIBC_YAML).read_text(encoding="utf-8")
    version = f"{yaml_scalar(text, 'version')}-r{yaml_scalar(text, 'epoch')}"
    if yaml_expected_commit(text) != commit:
        problems.append(f"{GLIBC_YAML}: expected-commit != lock {commit}")
    entry = registry[GLIBC_NAME]
    if entry["current_version"] != version:
        problems.append(f"{DISTRO}: {GLIBC_NAME} current_version != {version}")
    current = next((r for r in entry["releases"] if r["version"] == entry["current_version"]), None)
    if current is None or current["source"].get("commit") != commit:
        problems.append(f"{DISTRO}: {GLIBC_NAME} current release commit != lock {commit}")
    for name in GLIBC_SUBPACKAGES:
        if registry[name]["current_version"] != version:
            problems.append(f"{DISTRO}: {name} current_version != {version}")
    cdx = json.loads((root / GLIBC_CDX).read_text(encoding="utf-8"))
    properties = {p["name"]: p["value"] for p in cdx["components"][0]["properties"]}
    if properties.get("baseless:package-version") != version:
        problems.append(f"{GLIBC_CDX}: package-version != {version}")
    if properties.get("baseless:upstream-commit") != commit:
        problems.append(f"{GLIBC_CDX}: upstream-commit != lock {commit}")
    return problems


def parse_apkindex(data: bytes) -> dict[str, str]:
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
        member = archive.extractfile("APKINDEX")
        if member is None:
            raise UpdateError("APKINDEX missing from archive")
        text = member.read().decode("utf-8")
    versions: dict[str, str] = {}
    for block in text.split("\n\n"):
        fields = dict(
            line.split(":", 1) for line in block.splitlines() if ":" in line and len(line) > 2
        )
        if "P" in fields and "V" in fields:
            versions[fields["P"]] = fields["V"]
    return versions


def fetch_index(lock: dict) -> dict[str, str]:
    url = f"{lock['alpine']['repository']}/x86_64/APKINDEX.tar.gz"
    with urllib.request.urlopen(url, timeout=60) as response:  # noqa: S310 - fixed https URL
        return parse_apkindex(response.read())


def fetch_glibc_commit(lock: dict) -> str:
    """Commit đầu nhánh release glibc đang theo dõi (git ls-remote, không cần clone)."""
    glibc = lock["glibc"]
    ref = f"refs/heads/{glibc['branch']}"
    try:
        result = subprocess.run(
            ["git", "ls-remote", glibc["repository"], ref],
            check=True,
            capture_output=True,
            text=True,
            timeout=120,
        )
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError) as error:
        raise UpdateError(f"cannot resolve {ref} of {glibc['repository']}: {error}") from error
    fields = result.stdout.split()
    if len(fields) != 2 or fields[1] != ref or not COMMIT_RE.match(fields[0]):
        raise UpdateError(f"unexpected ls-remote output for {ref}: {result.stdout!r}")
    return fields[0]


def supersede(entry: dict, version: str, source: dict) -> None:
    """Thêm release mới; release trước đó chuyển sang eol (commit cũ không còn được build)."""
    for release in entry["releases"]:
        if release["status"] == "supported":
            release["status"] = "eol"
    entry["releases"].insert(0, {"version": version, "status": "supported", "source": source})
    entry["current_version"] = version


def apply_glibc(root: pathlib.Path, commit: str) -> tuple[str, str] | None:
    """Nâng glibc lên `commit`: tăng epoch, đồng bộ recipe, registry, CDX. Trả về (cũ, mới)."""
    lock = read_lock(root)
    old = lock["glibc"]["commit"]
    if commit == old:
        return None
    if not COMMIT_RE.match(commit):
        raise UpdateError(f"invalid glibc commit: {commit}")

    path = root / GLIBC_YAML
    text = path.read_text(encoding="utf-8")
    base = yaml_scalar(text, "version")
    epoch = int(yaml_scalar(text, "epoch")) + 1
    version = f"{base}-r{epoch}"
    text = yaml_set_package(yaml_set_expected_commit(text, commit), base, epoch)
    path.write_text(text, encoding="utf-8")

    registry_path = root / DISTRO
    registry = json.loads(registry_path.read_text(encoding="utf-8"))
    entries = {p["name"]: p for p in registry["packages"]}
    parent = entries[GLIBC_NAME]
    current = next(r for r in parent["releases"] if r["version"] == parent["current_version"])
    source = copy.deepcopy(current["source"])
    source["commit"] = commit
    # Các patch backport tự bỏ qua khi bản sửa đã nằm trên nhánh; không khẳng định patch nào được áp dụng.
    source.pop("patches", None)
    supersede(parent, version, source)
    for name in GLIBC_SUBPACKAGES:
        supersede(entries[name], version, {"type": "subpackage", "parent": GLIBC_NAME})
    registry_path.write_text(json.dumps(registry, indent=2) + "\n", encoding="utf-8")

    cdx_path = root / GLIBC_CDX
    cdx = json.loads(cdx_path.read_text(encoding="utf-8"))
    cdx["metadata"]["component"]["version"] = version
    cdx["metadata"]["component"]["purl"] = f"pkg:oci/{GLIBC_NAME}@{version}"
    component = cdx["components"][0]
    properties = [p for p in component["properties"] if p["name"] != "baseless:patch-commit"]
    for prop in properties:
        if prop["name"] == "baseless:package-version":
            prop["value"] = version
        elif prop["name"] == "baseless:upstream-commit":
            prop["value"] = commit
    component["properties"] = properties
    cdx_path.write_text(json.dumps(cdx, indent=2) + "\n", encoding="utf-8")

    lock["glibc"]["commit"] = commit
    write_lock(root, lock)
    return old, commit


def add_release(entry: dict, version: str, source: dict) -> None:
    if all(r["version"] != version for r in entry["releases"]):
        entry["releases"].insert(0, {"version": version, "status": "supported", "source": source})
    entry["current_version"] = version


def apply_update(root: pathlib.Path, index: dict[str, str]) -> dict[str, tuple[str, str]]:
    """Nâng lock theo `index`, đồng bộ các file. Trả về {gói: (cũ, mới)}."""
    lock = read_lock(root)
    changes: dict[str, tuple[str, str]] = {}
    for name, old in lock["packages"].items():
        new = index.get(name)
        if new is None:
            raise UpdateError(f"{name} is missing from the Alpine index")
        if not VERSION_RE.match(new):
            raise UpdateError(f"unexpected version for {name}: {new}")
        if new != old:
            changes[name] = (old, new)
            lock["packages"][name] = new
    if not changes:
        return changes

    registry_path = root / DISTRO
    registry = json.loads(registry_path.read_text(encoding="utf-8"))
    entries = {p["name"]: p for p in registry["packages"]}
    distro = lock["alpine"]["release"]
    debug_text = (root / DEBUG_YAML).read_text(encoding="utf-8")

    for name, (_, new) in changes.items():
        if name in MELANGE:
            path = root / MELANGE[name]
            text = yaml_set_pin(path.read_text(encoding="utf-8"), name, new)
            base, rel = split_version(new)
            path.write_text(yaml_set_package(text, base, rel), encoding="utf-8")
            add_release(
                entries[BASELESS_NAME[name]],
                new,
                {
                    "type": "apk",
                    "distro": f"alpine:{lock['alpine']['branch']}",
                    "purl": f"pkg:apk/alpine/{name}@{new}?distro=alpine-{distro}",
                },
            )
        else:
            debug_text = yaml_set_pin(debug_text, name, new)

    debug_changed = [n for n in changes if n not in MELANGE]
    if debug_changed:
        old_base = yaml_scalar(debug_text, "version")
        old_epoch = int(yaml_scalar(debug_text, "epoch"))
        busybox = lock["packages"]["busybox"]
        new_base, _ = split_version(busybox)
        epoch = old_epoch + 1 if new_base == old_base else 0
        debug_text = yaml_set_package(debug_text, new_base, epoch)
        add_release(
            entries[DEBUG_NAME],
            f"{new_base}-r{epoch}",
            {
                "type": "aggregate",
                "distro": f"alpine:{lock['alpine']['branch']}",
                "components": PURLS,
            },
        )
    (root / DEBUG_YAML).write_text(debug_text, encoding="utf-8")
    registry_path.write_text(json.dumps(registry, indent=2) + "\n", encoding="utf-8")
    (root / PURLS).write_text(render_purls(lock), encoding="utf-8")
    write_lock(root, lock)
    return changes


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    parser.add_argument("command", choices=["check", "update"])
    parser.add_argument("--root", type=pathlib.Path, default=pathlib.Path(__file__).resolve().parents[1])
    args = parser.parse_args()
    try:
        if args.command == "update":
            lock = read_lock(args.root)
            changes = apply_update(args.root, fetch_index(lock))
            for name, (old, new) in sorted(changes.items()):
                print(f"{name}: {old} -> {new}")
            glibc = apply_glibc(args.root, fetch_glibc_commit(lock)) if "glibc" in lock else None
            if glibc:
                print(f"glibc: {glibc[0][:10]} -> {glibc[1][:10]}")
            if not changes and not glibc:
                print("already up to date")
        problems = check(args.root)
    except UpdateError as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    for problem in problems:
        print(f"error: {problem}", file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
