"""Checks the running site against the made-up data in db/sample. Needs only Python 3."""
import json
import sys
import urllib.error
import urllib.request

BASE = (sys.argv[1] if len(sys.argv) > 1 else "http://localhost:8083") + "/api"


def get(path):
    try:
        with urllib.request.urlopen(BASE + path, timeout=30) as response:
            return response.status, json.load(response)
    except urllib.error.HTTPError as error:
        return error.code, json.load(error)


def check(name, actual, expected):
    if actual != expected:
        sys.exit(f"FAIL {name}\n  expected: {expected}\n  actual:   {actual}")
    print(f"ok   {name}")


check("health", get("/health"), (200, {"status": "UP"}))
check("stats", get("/stats")[1], {"versionCount": 4, "fileCount": 1, "executableCount": 3})
check("versions", [(v["versionString"], v["versionFamily"]) for v in get("/versions")[1]],
      [("1.00", "Classic"), ("1.09", "LoD"), ("1.09b", "LoD"), ("1.13c", "LoD")])
check("binaries", [(b["fileName"], b["architecture"], b["fileType"]) for b in get("/binaries?version=1.09b")[1]],
      [("Sample.dll", "x86", "dll")])

status, old = get("/functions/cross-version/1.00/Sample.dll")
functions = old["functions"]
check("all versions listed", old["versions"], ["1.00", "1.09", "1.09b", "1.13c"])
check("same signature", functions["OpenChest"]["similarities"],
      {"1.00": 1.0, "1.09": 0.95, "1.09b": 0.95, "1.13c": 0.95})
check("changed signature", functions["RollGold"]["similarities"],
      {"1.00": 1.0, "1.09": 0.82, "1.09b": 0.82, "1.13c": 0.65})
check("addresses", functions["OpenChest"]["addresses"],
      {"1.00": "0x10001000", "1.09": "0x10001000", "1.09b": "0x10001000", "1.13c": "0x10002000"})
check("counts", functions["OpenChest"]["instruction_counts"],
      {"1.00": 40, "1.09": 40, "1.09b": 40, "1.13c": 44})
check("removed function", list(functions["OldOnly"]["addresses"]), ["1.00"])
for name in ("FUN_10001300", "Ordinal_10042"):
    check(f"{name} is not matched", list(functions[name]["addresses"]), ["1.00"])

middle = get("/functions/cross-version/1.09/Sample.dll")[1]["functions"]
check("identical file scores 1", middle["FUN_10001300"]["similarities"], {"1.09": 1.0, "1.09b": 1.0})
check("repeated names are kept apart", sorted(k for k in middle if k.startswith("Helper")),
      ["Helper@0x10001400", "Helper@0x10001440"])

details = get("/functions/details/1.13c/Sample.dll/0x10002000")[1]
check("strings", details["strings"], ["chest is locked", "it's \"trapped\""])
check("globals", details["globals"], ["0x10008000"])

check("unknown version", get("/functions/cross-version/9.99/Sample.dll")[0], 404)
check("unknown file", get("/functions/cross-version/1.00/Missing.dll")[0], 404)
check("unknown address", get("/functions/details/1.00/Sample.dll/0x1")[0], 404)
check("bad address", get("/functions/details/1.00/Sample.dll/xyz")[0], 400)
print("All API checks passed")
