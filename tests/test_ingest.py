"""Checks what the Ghidra script stored for the two test DLLs built from tests/sample.c."""
import json
import urllib.request

BASE = "http://localhost:8083/api"


def get(path):
    with urllib.request.urlopen(BASE + path, timeout=30) as response:
        return json.load(response)


versions = [(v["versionString"], v["versionFamily"]) for v in get("/versions")]
assert versions == [("1.00", "Classic"), ("1.13c", "LoD")], versions

functions = get("/functions/cross-version/1.13c/D2Common.dll")["functions"]
names = {name.lstrip("_"): f for name, f in functions.items()}
chest, gold = names["OpenChest"], names["RollGold"]
print(json.dumps({"OpenChest": chest, "RollGold": gold}, indent=1))
assert set(chest["addresses"]) == {"1.00", "1.13c"}
assert chest["similarities"]["1.00"] == 0.95
assert chest["instruction_counts"]["1.00"] == chest["instruction_counts"]["1.13c"] > 0
assert gold["instruction_counts"]["1.00"] != gold["instruction_counts"]["1.13c"]

details = get(f"/functions/details/1.13c/D2Common.dll/{gold['addresses']['1.13c']}")
assert "too much gold" in " ".join(details["strings"]), details
print(f"{len(functions)} functions added; all ingest checks passed")
