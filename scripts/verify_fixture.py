"""Validate only the repository's synthetic enforcement fixture."""
import json
import pathlib
import sys

path = pathlib.Path(sys.argv[1])
data = json.loads(path.read_text(encoding="utf-8"))
if data.get("fixture") != "synthetic" or data.get("decision") not in {"pass", "fail"}:
    print("FAIL: malformed synthetic fixture")
    raise SystemExit(2)
if data["decision"] == "fail":
    print("FAIL: intentional synthetic negative fixture")
    raise SystemExit(1)
print("PASS: synthetic fixture accepted")
