#!/usr/bin/env python3
"""Verify the Bastion seal chain.

Each day Bastion seals its closing record with one line in seals/chain.jsonl:

    hash_dia = SHA-256( hash_dia_anterior + manifest_sha256 )

where both inputs are lowercase hex strings and the first day's hash_dia_anterior is 64 zeros.
If any past record were edited, its manifest hash would change and every later hash_dia would break.

Usage:
    python verify.py                       # checks the whole chain
    python verify.py --manifest FILE DATE  # also checks a manifest you received against the seal for DATE

Standard library only. Exit code 0 if everything checks out, 1 otherwise.
"""
import hashlib
import json
import os
import sys

CHAIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "seals", "chain.jsonl")
GENESIS = "0" * 64


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def main():
    records = [json.loads(line) for line in open(CHAIN, encoding="utf-8") if line.strip()]
    previous, ok = GENESIS, True
    for i, r in enumerate(records):
        expected = hashlib.sha256((r["hash_dia_anterior"] + r["manifest_sha256"]).encode()).hexdigest()
        linked = r["hash_dia_anterior"] == previous
        valid = r["hash_dia"] == expected
        if not (linked and valid):
            ok = False
            print(f"FAIL  {r['fecha_utc']}  linked={linked}  hash_valid={valid}")
        previous = r["hash_dia"]
    print(f"{len(records)} sealed days checked: " + ("chain intact" if ok else "chain BROKEN"))
    if ok and records:
        print(f"latest: {records[-1]['fecha_utc']}  {records[-1]['hash_dia']}")
    if "--manifest" in sys.argv:
        i = sys.argv.index("--manifest")
        path, date = sys.argv[i + 1], sys.argv[i + 2]
        seal = next((r for r in records if r["fecha_utc"] == date), None)
        if seal is None:
            print(f"no seal for {date}"); ok = False
        else:
            match = sha256_file(path) == seal["manifest_sha256"]
            print(f"manifest for {date}: " + ("matches the seal" if match else "DOES NOT match the seal"))
            ok = ok and match
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
