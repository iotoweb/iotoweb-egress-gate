#!/usr/bin/env python3
"""Asks osv.dev whether any library in Cargo.lock has a known security hole. Exit 1 if one has."""
import json
import pathlib
import sys
import tomllib
import urllib.request

lock = tomllib.loads((pathlib.Path(__file__).parent.parent / "Cargo.lock").read_text())
packages = [p for p in lock["package"] if "source" in p]
ask = {"queries": [{"package": {"ecosystem": "crates.io", "name": p["name"]}, "version": p["version"]} for p in packages]}
request = urllib.request.Request("https://api.osv.dev/v1/querybatch", json.dumps(ask).encode(), {"content-type": "application/json"})
answers = json.load(urllib.request.urlopen(request, timeout=60))["results"]
found = [(p["name"], p["version"], v["id"]) for p, a in zip(packages, answers) for v in a.get("vulns", [])]
print(f"{len(packages)} libraries, {len(found)} known holes")
for name, version, which in found:
    print(f"  {name} {version}: https://osv.dev/vulnerability/{which}")
sys.exit(bool(found))
