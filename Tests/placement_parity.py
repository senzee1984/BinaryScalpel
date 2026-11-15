"""Compare traditional Methods 1/2 with a separately supplied Python prototype.

Run --self-test first to generate the small fixtures. Real samples are optional.
This script never executes a generated PE. Method 2 passes the same selected cave
to Python: candidate filtering is stricter, but emitted trampoline semantics match.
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
parser.add_argument("--samples", type=Path)
args = parser.parse_args()
root = Path(__file__).resolve().parents[1]
fixtures = root / "artifacts/regression/self-contained/trampoline"
output = root / "artifacts/regression/placement-parity"
output.mkdir(parents=True, exist_ok=True)
spec = importlib.util.spec_from_file_location("prototype", args.baseline.resolve())
prototype = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = prototype
spec.loader.exec_module(prototype)
runner = root / "Tests/bin/Release/net10.0/BinaryScalpel.Regression.dll"
cases = [(f"fixture-{variant}", fixtures / f"runtime-{variant}.exe", 0x1004, "hex", "83C101")
         for variant in ("mov", "rip", "call")]
if args.samples:
    samples = args.samples.resolve()
    cases += [
        ("whitepaper-procmon-nop1", samples / "Procmon64.exe", 0xA310B, "nop", "1"),
        ("whitepaper-procmon-nop16", samples / "Procmon64.exe", 0xA310B, "nop", "16"),
        ("latale-entry", samples / "CustomLatale.exe", 0x1000, "nop", "16"),
        ("latale-interior", samples / "CustomLatale.exe", 0x1007, "nop", "16"),
        ("latale-bin", samples / "CustomLatale.exe", 0x1000, "bin", str(samples / "msg.bin")),
        ("python-call", samples / "python.exe", 0x12A0, "nop", "16"),
    ]
results = []
for name, sample, hook, kind, value in cases:
    before_hash = hashlib.sha256(sample.read_bytes()).hexdigest()
    payload = b"\x90" * int(value) if kind == "nop" else bytes.fromhex(value) if kind == "hex" else Path(value).read_bytes()
    for method in (1, 2):
        case = f"{name}-m{method}"
        prefix = output / case
        print(f"Comparing {case}...", flush=True)
        subprocess.run(["dotnet", str(runner), "--placement", str(sample), str(method), hex(hook), kind, value, str(prefix), ".hook"], check=True, timeout=180)
        plan = json.loads(prefix.with_suffix(".json").read_text())
        pe = pefile.PE(str(sample))
        with contextlib.redirect_stdout(io.StringIO()):
            if method == 1:
                expected = prototype.NewSectionInjector(pe).inject(hook, payload, ".hook")
            else:
                cave = prototype.CodeCave(rva=plan["trampoline"], size=plan["capacity"], section_name=plan["section"], file_offset=plan["offset"])
                expected = prototype.CodeCaveInjector(pe).inject(hook, payload, cave)
        actual = prefix.with_suffix(".exe").read_bytes()
        same = actual == expected
        results.append({"case": case, "passed": same, "hook": hook, "overwritten": plan["overwritten"],
                        "detached": plan["required"], "total_footprint": plan["footprint"],
                        "source_sha256": before_hash, "sha256": hashlib.sha256(actual).hexdigest()})
        if not same:
            prefix.with_name(case + "-python").with_suffix(".exe").write_bytes(expected)
            diffs = [i for i, (a, b) in enumerate(zip(actual, expected)) if a != b]
            print(f"FAIL {case}: lengths {len(actual)}/{len(expected)}, first differences {diffs[:20]}", flush=True)
        else:
            print(f"PASS {case}: entire file identical; {plan['overwritten']} hook + {plan['required']} detached = {plan['footprint']} B", flush=True)
    if hashlib.sha256(sample.read_bytes()).hexdigest() != before_hash:
        raise RuntimeError(f"Source changed: {sample}")
(output / "summary.json").write_text(json.dumps(results, indent=2))
failures = [r["case"] for r in results if not r["passed"]]
if failures:
    raise SystemExit("Parity failures: " + ", ".join(failures))
print(f"PASS {len(results)} full-file Python parity cases.")
