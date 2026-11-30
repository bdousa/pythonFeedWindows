"""Bind staged distribution files to a review run; never resolve again at publication."""

import argparse
import hashlib
import json
import re
from pathlib import Path


def canonical_name(value: str) -> str:
    return re.sub(r"[-_.]+", "-", value).lower()


def asset_files(package_dir: Path) -> list[Path]:
    if not package_dir.is_dir():
        raise ValueError("Reviewed package directory is missing; a new security review is required.")
    files = sorted(package_dir.iterdir())
    if not files:
        raise ValueError("No reviewed package files were staged.")
    for path in files:
        if path.is_symlink() or not path.is_file() or not path.name.endswith((".whl", ".tar.gz")):
            raise ValueError(f"Unexpected reviewed package entry: {path.name}")
    return files


def sha256(path: Path) -> str:
    with path.open("rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()


def main_distribution(files: list[Path], package_name: str, version: str) -> Path:
    for path in files:
        if path.name.endswith(".whl"):
            parts = path.name.split("-")
            if len(parts) >= 5 and canonical_name(parts[0]) == canonical_name(package_name) and parts[1] == version:
                return path
        else:
            stem = path.name[:-7]
            suffix = f"-{version}"
            if stem.endswith(suffix) and canonical_name(stem[:-len(suffix)]) == canonical_name(package_name):
                return path
    raise ValueError(f"The reviewed files do not contain {package_name}=={version}.")


def validate_identity(manifest: dict, package_name: str, requested_version: str, run_id: str) -> str:
    if not isinstance(manifest, dict) or manifest.get("schemaVersion") != 1 or manifest.get("runId") != run_id:
        raise ValueError("Reviewed package assets belong to a different run or unsupported manifest.")
    if canonical_name(manifest.get("packageName", "")) != canonical_name(package_name):
        raise ValueError("Reviewed package name does not match the publication request.")
    version = manifest.get("packageVersion", "")
    if not isinstance(version, str) or not version or version.lower() == "latest":
        raise ValueError("Reviewed assets must identify an exact resolved version.")
    if requested_version and requested_version.lower() != "latest" and requested_version != version:
        raise ValueError("Reviewed package version does not match the publication request.")
    return version


def record_assets(package_dir: Path, manifest_path: Path, package_name: str,
                  requested_version: str, resolved_version: str, run_id: str) -> dict:
    # Invalidate any previous inventory before inspecting this acquisition attempt.
    manifest_path.unlink(missing_ok=True)
    manifest = {
        "schemaVersion": 1,
        "runId": run_id,
        "packageName": canonical_name(package_name),
        "packageVersion": resolved_version,
    }
    version = validate_identity(manifest, package_name, requested_version, run_id)
    files = asset_files(package_dir)
    manifest["mainFile"] = main_distribution(files, package_name, version).name
    manifest["files"] = [
        {"name": path.name, "size": path.stat().st_size, "sha256": sha256(path)}
        for path in files
    ]
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest


def verify_assets(package_dir: Path, manifest_path: Path, package_name: str,
                  requested_version: str, run_id: str) -> dict:
    if not manifest_path.is_file():
        raise ValueError("Reviewed asset inventory is missing; a new security review is required.")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    version = validate_identity(manifest, package_name, requested_version, run_id)
    files = asset_files(package_dir)
    expected = manifest.get("files", [])
    if not isinstance(expected, list) or not expected:
        raise ValueError("Reviewed asset inventory is empty or invalid.")
    if sorted(item["name"] for item in expected) != [path.name for path in files]:
        raise ValueError("Reviewed package file set changed (missing, extra, or duplicate entries).")
    by_name = {path.name: path for path in files}
    for item in expected:
        path = by_name[item["name"]]
        if path.stat().st_size != item["size"] or sha256(path) != item["sha256"]:
            raise ValueError(f"Reviewed package checksum mismatch: {path.name}")
    if main_distribution(files, package_name, version).name != manifest.get("mainFile"):
        raise ValueError("Reviewed primary distribution does not match the inventory.")
    return manifest


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("record", "verify"))
    parser.add_argument("--package-dir", type=Path, required=True)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--package-name", required=True)
    parser.add_argument("--package-version", default="latest")
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--resolved-version")
    args = parser.parse_args()
    try:
        if args.command == "record":
            if not args.resolved_version:
                parser.error("record requires --resolved-version")
            manifest = record_assets(args.package_dir, args.manifest, args.package_name,
                                     args.package_version, args.resolved_version, args.run_id)
        else:
            manifest = verify_assets(args.package_dir, args.manifest, args.package_name,
                                     args.package_version, args.run_id)
    except (ValueError, KeyError, TypeError, OSError) as exc:
        parser.exit(1, f"Reviewed package assets: {exc}\n")
    print(f"Verified {manifest['packageName']}=={manifest['packageVersion']}: {len(manifest['files'])} files")


if __name__ == "__main__":
    main()