#!/usr/bin/env python3
"""Compare compiled public JVM declarations without adding a distributable dependency.

Use --update only after API/version review. Includes compiler-exposed public declarations
conservatively; Kotlin nullability/metadata semantics still need source/consumer review.
"""
import argparse
import io
import json
import os
import re
from pathlib import Path
import shutil
import subprocess
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[1]
MODULES = ("core", "platform", "cloud", "litert", "catalog", "rag", "vector", "assistant")


def snapshot(bundle, modules=MODULES):
    java_home = os.environ.get("JAVA_HOME")
    javap = str(Path(java_home) / "bin/javap") if java_home else shutil.which("javap")
    if not javap:
        raise ValueError("JDK javap required; set JAVA_HOME to JDK 17")
    result = {}
    with tempfile.TemporaryDirectory(prefix="federis-api-") as temp:
        for module in modules:
            artifacts = [p for p in (bundle / "maven/com/federis/edge" / module).glob("*/*")
                         if p.suffix in {".aar", ".jar"} and not p.name.endswith("-sources.jar")]
            if len(artifacts) != 1:
                raise ValueError(f"Expected one code artifact for {module}")
            artifact = artifacts[0]
            with zipfile.ZipFile(artifact) as archive:
                content = archive.read("classes.jar") if artifact.suffix == ".aar" else artifact.read_bytes()
            jar = Path(temp) / f"{module}.jar"
            jar.write_bytes(content)
            with zipfile.ZipFile(io.BytesIO(content)) as archive:
                names = sorted(n[:-6].replace("/", ".") for n in archive.namelist()
                               if n.endswith(".class") and n != "module-info.class" and not re.search(r"\$\d+(?=[^A-Za-z_0-9]|$)", n))
            output = subprocess.run([javap, "-public", "-s", "-constants", "-classpath", str(jar), *names],
                                    check=True, text=True, capture_output=True).stdout
            declarations = []
            active = False
            for line in output.splitlines():
                if line.startswith("Compiled from "):
                    active = False
                elif line.endswith("{"):
                    active = line.startswith("public ")
                    if active:
                        declarations.append(line)
                elif active and line.strip():
                    declarations.append(line.strip())
                    if line == "}":
                        active = False
            result[module] = declarations
    return result


def entries(lines):
    owner = ""
    items = set()
    for line in lines:
        if line.endswith("{"):
            owner = line
        if re.search(r"\$\d+(?=[^A-Za-z_0-9]|$)", owner):
            continue
        if line != "}":
            items.add((owner, line))
    return items


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bundle", type=Path, default=ROOT / "packages/android/build/sdk-bundle")
    parser.add_argument("--baseline", type=Path, default=ROOT / "packages/android/api/public-jvm.json")
    parser.add_argument("--update", action="store_true")
    parser.add_argument("--runtime-independent", action="store_true", help="Check only the seven runtime-independent developer preview modules")
    args = parser.parse_args()
    modules = tuple(module for module in MODULES if not args.runtime_independent or module != "litert")
    if args.runtime_independent and args.update:
        parser.error("The preview release check must not overwrite the complete API baseline")
    current = snapshot(args.bundle, modules)
    if args.update:
        args.baseline.parent.mkdir(parents=True, exist_ok=True)
        args.baseline.write_text(json.dumps(current, indent=2, sort_keys=True) + "\n")
        print("Updated public JVM API baseline; review and version changes before committing")
        return
    baseline = json.loads(args.baseline.read_text())
    if args.runtime_independent:
        baseline = {module: baseline[module] for module in modules}
    if set(baseline) != set(current):
        raise ValueError("SDK module inventory changed; review the API baseline")
    removed = []
    additions = 0
    for module in modules:
        before, after = entries(baseline[module]), entries(current[module])
        removed.extend(f"{module}: {owner} :: {member}" for owner, member in sorted(before - after))
        additions += len(after - before)
    if removed:
        raise ValueError("Removed/changed public JVM declarations:\n" + "\n".join(removed))
    print(f"PASS: all {len(modules)} modules retain public JVM declarations ({additions} additive declarations; review Kotlin semantics separately)")


if __name__ == "__main__":
    main()
