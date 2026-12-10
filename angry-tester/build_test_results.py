"""Builds angry-tester/test_results.json from test docstrings + junit.xml."""
import ast, json, re, sys, xml.etree.ElementTree as ET
from pathlib import Path

root = Path(__file__).parent
files = sorted((root / "tests").glob("test_angry_*.py"))
CATS = {"SEC": "security", "AVL": "availability", "LOG": "logic", "POS": "functional_positive",
        "NEG": "functional_negative", "BND": "boundary"}

meta = {}
for f in files:
    for node in ast.walk(ast.parse(f.read_text(encoding="utf-8"))):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name.startswith("test_"):
            doc = ast.get_docstring(node) or ""
            lines = doc.splitlines()
            d = {"test_id": lines[0].strip(), "file": f"angry-tester/tests/{f.name}"}
            for ln in lines[1:]:
                if ":" in ln:
                    k, v = ln.split(":", 1)
                    d[k.strip()] = v.strip()
            meta[node.name] = d

# Group parametrized cases by base test name.
results = {}
for tc in ET.parse(root / "junit.xml").getroot().iter("testcase"):
    base = tc.get("name").split("[")[0]
    fail = tc.find("failure") if tc.find("failure") is not None else tc.find("error")
    skip = tc.find("skipped")
    r = results.setdefault(base, {"fail": [], "skip": [], "n": 0})
    r["n"] += 1
    if fail is not None:
        msg = (fail.get("message") or "").split("\n")[0]
        msg = re.sub(r"^\w+(Error)?: ", "", msg)
        r["fail"].append(msg[:400])
    elif skip is not None:
        r["skip"].append(skip.get("message") or "skipped")

tests = []
for name, m in meta.items():
    r = results.get(name, {"fail": [], "skip": ["not collected"], "n": 0})
    if r["fail"]:
        result, actual = "FAIL", " | ".join(r["fail"])
    elif r["skip"] or not r["n"]:
        result, actual = "NOT RUN", ""
    else:
        result, actual = "PASS", "As expected" + (f" ({r['n']} cases)" if r["n"] > 1 else "")
    t = {"test_id": m["test_id"], "category": CATS[m["test_id"].split("-")[1]], "target": m.get("target", ""),
         "scenario": m.get("scenario", ""), "input": m.get("input", ""), "expected": m.get("expected", ""),
         "actual": actual, "result": result, "linked_finding": m.get("finding", ""), "test_file": m["file"]}
    if result == "NOT RUN":
        t["not_run_reason"] = "; ".join(r["skip"])
    tests.append(t)

tests.sort(key=lambda t: t["test_id"])
out = {"framework": "pytest 8 + FastAPI TestClient + mcp.Client (in-process and stdio/HTTP subprocess)",
       "command": "uv run --no-active pytest angry-tester/tests --junitxml=angry-tester/junit.xml",
       "test_files": [f"angry-tester/tests/{f.name}" for f in files], "tests": tests}
(root / "test_results.json").write_text(json.dumps(out, indent=2, ensure_ascii=False), encoding="utf-8")
print({k: sum(t["result"] == k for t in tests) for k in ("PASS", "FAIL", "NOT RUN")})
for t in tests:
    if t["result"] != "PASS": print(t["test_id"], t["result"], t["actual"][:160])
