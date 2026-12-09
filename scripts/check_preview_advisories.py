#!/usr/bin/env python3
"""Point-in-time defensive OSV query of the reviewed public runtime coordinates only."""
import json
import urllib.request

COORDINATES = (
    ("org.jetbrains.kotlin:kotlin-stdlib", "2.4.0"),
    ("org.jetbrains.kotlinx:kotlinx-coroutines-core", "1.10.2"),
    ("org.jetbrains.kotlinx:kotlinx-coroutines-core-jvm", "1.10.2"),
    ("org.jetbrains.kotlinx:kotlinx-coroutines-bom", "1.10.2"),
    ("org.jetbrains:annotations", "23.0.0"),
    ("com.google.code.gson:gson", "2.14.0"),
    ("com.google.errorprone:error_prone_annotations", "2.48.0"),
)
queries = {"queries": [{"package": {"name": name, "ecosystem": "Maven"}, "version": version} for name, version in COORDINATES]}
request = urllib.request.Request("https://api.osv.dev/v1/querybatch", data=json.dumps(queries).encode(), headers={"Content-Type": "application/json"})
with urllib.request.urlopen(request, timeout=30) as response:
    results = json.load(response)["results"]
if len(results) != len(COORDINATES):
    raise SystemExit("Unexpected OSV result count")
for (name, version), result in zip(COORDINATES, results):
    if result.get("vulns"):
        raise SystemExit(f"Review required: known advisory match for {name}:{version}")
print(f"PASS: {len(results)} exact public Maven coordinates returned no OSV advisory match; not a comprehensive audit")
