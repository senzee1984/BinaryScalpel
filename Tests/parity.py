"""Compare the desktop service with the separately supplied Python prototype.

Run: python Tests/parity.py --baseline ../BinaryScalpel.py --samples ..
The original samples are read only. Generated copies are never executed.
"""
import argparse
import contextlib
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import sys

import pefile

parser = argparse.ArgumentParser()
parser.add_argument("--baseline", type=Path, required=True)
parser.add_argument("--samples", type=Path, required=True)
parser.add_argument("--case", help="Run one named case")
parser.add_argument("--runner", type=Path, help="Override the compiled regression driver")
args = parser.parse_args()
root = Path(__file__).resolve().parents[1]
output = root / "artifacts" / "regression"
output.mkdir(parents=True, exist_ok=True)
spec = importlib.util.spec_from_file_location("prototype", args.baseline.resolve())
prototype = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = prototype
spec.loader.exec_module(prototype)
runner = args.runner.resolve() if args.runner else root / "Tests/bin/Release/net10.0/BinaryScalpel.Regression.dll"
cases = [
    ("python-nop16", "python.exe", 0x12A0, "nop", "16"),
    ("python-nop160", "python.exe", 0x12A0, "nop", "160"),
    ("python-hex", "python.exe", 0x12A0, "hex", "669066909090"),
    ("python-capacity", "python.exe", 0x12A0, "nop", "4096"),
    ("latale-nop640", "CustomLatale.exe", 0x1000, "nop", "640"),
    ("latale-bin640", "CustomLatale.exe", 0x1000, "bin", str((args.samples / "msg.bin").resolve())),
]
failures = []
results = []
analysis_cache = {}
for name, filename, rva, kind, value in cases:
    if args.case and args.case != name:
        continue
    sample = (args.samples / filename).resolve()
    if not sample.is_file():
        raise FileNotFoundError(f"Missing regression sample: {sample}")
    print(f"Comparing {name}...", flush=True)
    subprocess.run(["dotnet", str(runner), str(sample), hex(rva), kind, value, str(output / name)], check=True, timeout=180)
    actual = json.loads((output / f"{name}.json").read_text())
    payload = b"\x90" * int(value) if kind == "nop" else bytes.fromhex(value) if kind == "hex" else Path(value).read_bytes()
    log = io.StringIO()
    with contextlib.redirect_stdout(log):
        key = (sample, rva, len(payload))
        if key not in analysis_cache:
            pe = pefile.PE(str(sample))
            analyzer = prototype.PEAnalyzer(pe)
            analysis_cache[key] = (pe, analyzer, prototype.ImpactAnalyzer(analyzer).analyze(rva, len(payload)))
        pe, analyzer, expected = analysis_cache[key]
        expected_bytes = prototype.InPlaceInserter(pe, analyzer).insert(rva, payload, expected) if expected.is_feasible else None
    (output / f"{name}-python.log").write_text(log.getvalue(), encoding="utf-8")
    zones = [[z.start_rva, z.end_rva, z.shift_amount, z.absorbing_padding_rva, z.absorbing_padding_size] for z in expected.shift_zones]
    (output / f"{name}-python.json").write_text(json.dumps({
        "source_sha256": hashlib.sha256(sample.read_bytes()).hexdigest(),
        "prototype_sha256": hashlib.sha256(args.baseline.read_bytes()).hexdigest(),
        "feasible": expected.is_feasible, "padding": expected.available_padding, "zones": zones,
        "sha256": hashlib.sha256(expected_bytes).hexdigest().upper() if expected_bytes is not None else None,
    }, indent=2))
    checks = {
        "feasibility": expected.is_feasible == actual["feasible"],
        "padding": expected.available_padding == actual["padding"],
        "zones": zones == actual["zones"],
        "bytes": (hashlib.sha256(expected_bytes).hexdigest().upper() if expected_bytes is not None else None) == actual["sha256"],
    }
    if expected_bytes is not None:
        (output / f"{name}-python.exe").write_bytes(expected_bytes)
    passed = all(checks.values())
    results.append({"case": name, "passed": passed, "checks": checks})
    if not passed:
        failures.append(name)
    print(f"{'PASS' if passed else 'FAIL'} {name}: {checks}", flush=True)
(output / "summary.json").write_text(json.dumps(results, indent=2))
if failures:
    raise SystemExit("Parity failures: " + ", ".join(failures))
