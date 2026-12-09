#!/usr/bin/env python3
"""Verify the exact combined source inventory; refresh only existing declared paths."""
import argparse
import hashlib
import json
import plistlib
from pathlib import Path, PurePosixPath
import re
import subprocess

ROOT = Path(__file__).resolve().parent.parent
MANIFEST = "preview-source-manifest.json"
WRAPPER = "packages/android/gradle/wrapper/gradle-wrapper.jar"
WRAPPER_HASH = "7d3a4ac4de1c32b59bc6a4eb8ecb8e612ccd0cf1ae1e99f66902da64df296172"
FORBIDDEN = {".so", ".dll", ".dylib", ".apk", ".aar", ".gguf", ".litertlm", ".safetensors", ".onnx", ".tflite", ".keystore", ".p12", ".pem", ".key", ".zip", ".xcframework"}
SECRET = re.compile(rb"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----|\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[A-Z0-9]{16}|AIza[A-Za-z0-9_-]{30,}|sk-[A-Za-z0-9]{24,})\b")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--refresh-manifest", action="store_true", help="Rehash existing declared paths after reviewed source edits")
    args = parser.parse_args()
    meta = json.loads((ROOT / MANIFEST).read_text())
    assert set(meta) == {"format", "version", "license", "releaseStatus", "platforms", "modules", "files"}, "Unexpected manifest metadata"
    assert meta["format"] == 1 and meta["license"] == "PolyForm-Small-Business-1.0.0"
    assert meta["version"] == "0.1.0-preview.5" and meta["releaseStatus"] == "private-review-only"
    assert meta["platforms"] == ["android", "swift-ios"]
    assert meta["modules"] == ["core", "platform", "cloud", "catalog", "rag", "vector", "assistant"]
    declared = meta["files"]
    if (ROOT / ".git").exists():
        output = subprocess.check_output(["git", "ls-files", "-z"], cwd=ROOT)
        actual = {name.decode() for name in output.split(b"\0") if name}
    else:
        actual = {p.relative_to(ROOT).as_posix() for p in ROOT.rglob("*") if p.is_file() or p.is_symlink()}
    assert actual == set(declared) | {MANIFEST}, "Source inventory mismatch"
    for name, expected in declared.items():
        assert re.fullmatch(r"[0-9a-f]{64}", expected), "Invalid manifest digest"
        path = PurePosixPath(name)
        assert not path.is_absolute() and ".." not in path.parts and str(path) == name
        assert not any(part in {".git", ".gradle", ".build", "build", "litert", "historical-licensing", "local.properties", "checkpoint.md"} for part in path.parts)
        assert path.suffix.lower() not in FORBIDDEN, f"Forbidden payload: {name}"
        target = ROOT / name
        assert target.is_file() and not target.is_symlink() and target.resolve().is_relative_to(ROOT)
        data = target.read_bytes()
        assert len(data) < 3_000_000, f"Oversize source: {name}"
        digest = hashlib.sha256(data).hexdigest()
        if path.suffix == ".jar":
            assert name == WRAPPER and digest == WRAPPER_HASH, "Unreviewed binary"
        else:
            data.decode("utf-8")
            assert not SECRET.search(data), f"Credential marker: {name}"
        if args.refresh_manifest:
            declared[name] = digest
        else:
            assert digest == expected, f"Source digest mismatch: {name}"
    assert hashlib.sha256((ROOT / "LICENSE").read_bytes()).hexdigest() == "2f81e317d36f83a199c9fa10bcb250775fd90510303eaeb15aac2d8f0c1fc2d6", "Unmodified official PolyForm license required"
    assert "ADDITIONAL_PERMISSIONS.md" in declared and "NOTICE" in declared
    assert "SECURITY.md" in declared and "contact@federis.in" in (ROOT / "SECURITY.md").read_text(), "Approved security contact missing"
    privacy = "packages/swift/Sources/FederisEdge/PrivacyInfo.xcprivacy"
    assert privacy in declared
    assert plistlib.loads((ROOT / privacy).read_bytes()) == {"NSPrivacyTracking":False,"NSPrivacyTrackingDomains":[],"NSPrivacyCollectedDataTypes":[],"NSPrivacyAccessedAPITypes":[{"NSPrivacyAccessedAPIType":"NSPrivacyAccessedAPICategoryFileTimestamp","NSPrivacyAccessedAPITypeReasons":["C617.1"]}]}, "Unexpected SDK privacy declaration"
    if args.refresh_manifest:
        (ROOT / MANIFEST).write_text(json.dumps(meta, indent=2) + "\n")
    print(f"PASS: {len(declared)} exact PolyForm preview source files; no unreviewed binary payload")


if __name__ == "__main__":
    main()
