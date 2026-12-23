#!/usr/bin/env python3
"""Verify the Bastion seal chain, without trusting Bastion.

One chain, one rule, since the first sealed day:

    hash_dia = SHA-256( hash_dia_anterior + manifest_sha256 )      (lowercase hex strings; first previous = 64 zeros)

v1 seals are just that. v2 seals (line field "v": 2) add the Merkle root of the cut and the id of the key that
signed it. Each v2 seal carries a hybrid signature, valid only if BOTH parts are valid:
    - Ed25519 (RFC 8032)
    - SLH-DSA-SHA2-256s (NIST FIPS 205, category 5), a hash-based scheme meant to resist quantum computers
The signing key is certified by Bastion's root key, whose fingerprint is fixed in this file (ROOT_FINGERPRINT).
The first v2 seal links to the last v1 seal, so the v1 history is covered by the first signature.

What it checks:
    python verify.py                      chain links and hashes; every v2 signature and its certificate
    python verify.py --chain-only         chain links and hashes only (Python standard library, no extra packages)
    python verify.py --ots                also checks the Bitcoin anchors (OpenTimestamps) against two block explorers
    python verify.py --cut DIR            a delivered cut (folder date=...): every file against its manifest, the
                                          manifest against the seal and, for v2, the Merkle root against the seal
    python verify.py --proof FILE         one row and its inclusion proof against the sealed Merkle root
    python verify.py --manifest FILE DATE a manifest you received against the seal for DATE
    python verify.py --vectors            runs the test vectors in test-vectors/: a sample record signed with a
                                          TEST key (not Bastion's) and tampered copies, each with its expected result

Signatures need:  pip install cryptography slh-dsa
Recommended:      liboqs-python (Open Quantum Safe), so each SLH-DSA signature is checked by two independent
                  implementations. Without it, only one is used and the output says so.
Bitcoin anchors:  pip install opentimestamps

Exit code 0 only if everything that was checked is valid.
"""
import base64, hashlib, json, os, shutil, sys, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
CHAIN = os.path.join(HERE, "seals", "chain.jsonl")
SIGNATURES = os.path.join(HERE, "seals", "signatures")
OTS_DIR = os.path.join(HERE, "seals", "ots")
KEYS = os.path.join(HERE, "keys")
GENESIS = "0" * 64
# SHA-256 of JCS({"ed25519": <hex>, "slh_dsa": <hex>}) of Bastion's root public key. Also published on bastionrecord.com.
ROOT_FINGERPRINT = "f1554449c61d8f1035cbcdf08d3c0549efb71dd2bca3e7cf509168683b93a7cb"
EXPLORERS = {"mempool.space": "https://mempool.space/api", "blockstream.info": "https://blockstream.info/api"}

failures = []


def use_base(folder, fingerprint=None):
    """Point the checks at another copy of the repository layout (used by --vectors)."""
    global CHAIN, SIGNATURES, OTS_DIR, KEYS, ROOT_FINGERPRINT
    CHAIN = os.path.join(folder, "seals", "chain.jsonl")
    SIGNATURES = os.path.join(folder, "seals", "signatures")
    OTS_DIR = os.path.join(folder, "seals", "ots")
    KEYS = os.path.join(folder, "keys")
    if fingerprint:
        ROOT_FINGERPRINT = fingerprint


def fail(msg):
    failures.append(msg)
    print("FAIL  " + msg)


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def load(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


# ---------- JCS, RFC 8785 (what Bastion signs and hashes) ----------
def jcs(x):
    if isinstance(x, bool) or x is None:
        return json.dumps(x)
    if isinstance(x, int):
        return str(x)
    if isinstance(x, float):
        if x != x or x in (float("inf"), float("-inf")):
            raise ValueError("non-finite number")
        if x == int(x) and abs(x) < 2 ** 53:
            return str(int(x))
        r = repr(x)
        if "e" in r:
            m, e = r.split("e"); e = int(e)
            r = f"{m}e{'+' if e > 0 else '-'}{abs(e)}"
        return r
    if isinstance(x, str):
        return json.dumps(x, ensure_ascii=False)
    if isinstance(x, list):
        return "[" + ",".join(jcs(v) for v in x) + "]"
    if isinstance(x, dict):
        keys = sorted(x, key=lambda k: k.encode("utf-16-be"))
        return "{" + ",".join(json.dumps(k, ensure_ascii=False) + ":" + jcs(x[k]) for k in keys) + "}"
    raise TypeError(type(x))


# ---------- 1. chain ----------
def check_chain():
    records = [json.loads(line) for line in open(CHAIN, encoding="utf-8") if line.strip()]
    previous = GENESIS
    for r in records:
        expected = hashlib.sha256((r["hash_dia_anterior"] + r["manifest_sha256"]).encode()).hexdigest()
        if r["hash_dia_anterior"] != previous or r["hash_dia"] != expected:
            fail(f"chain {r['fecha_utc']}: linked={r['hash_dia_anterior'] == previous} hash_valid={r['hash_dia'] == expected}")
        previous = r["hash_dia"]
    v2 = [r for r in records if r.get("v") == 2]
    if v2:   # if signing ever fails, Bastion still seals the day unsigned rather than lose it: shown, not hidden
        first = records.index(v2[0])
        for r in records[first:]:
            if r.get("v") != 2:
                print(f"WARN  {r['fecha_utc']}: sealed without signature after signing started (chain still holds)")
    print(f"chain: {len(records)} seals ({len(records) - len(v2)} v1, {len(v2)} v2), "
          + ("intact" if not failures else "BROKEN"))
    if records:
        print(f"latest: {records[-1]['fecha_utc']}  {records[-1]['hash_dia']}")
    return records


# ---------- 2. signatures ----------
class Signatures:
    def __init__(self):
        try:
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
            import slhdsa
        except ImportError:
            raise SystemExit("Signatures need: pip install cryptography slh-dsa   (or run with --chain-only)")
        self.ed, self.slhdsa = Ed25519PublicKey, slhdsa
        try:
            import oqs
            self.oqs = oqs
        except ImportError:
            self.oqs = None
        self.impl = "slh-dsa + liboqs" if self.oqs else "slh-dsa only (install liboqs-python for a second check)"

    def verify(self, obj, sig, pub, purpose):
        if sig.get("proposito") != purpose:
            return f"purpose is {sig.get('proposito')!r}, expected {purpose!r}"
        if sig.get("key_id") != pub["key_id"] or sig.get("slh_dsa_param") != "SLH-DSA-SHA2-256s":
            return "signature made with another key or parameter set"
        m = jcs(obj).encode()
        ctx = f"bastion.v2/{purpose}".encode()
        try:
            self.ed.from_public_bytes(bytes.fromhex(pub["ed25519"])).verify(bytes.fromhex(sig["ed25519"]), ctx + b"\x00" + m)
        except Exception:
            return "Ed25519 part invalid"
        s = base64.b64decode(sig["slh_dsa"])
        p = self.slhdsa.PublicKey.from_digest(bytes.fromhex(pub["slh_dsa"]), self.slhdsa.sha2_256s)
        if not p.verify_pure(m, s, ctx):
            return "SLH-DSA part invalid (slh-dsa)"
        if self.oqs:
            with self.oqs.Signature("SLH_DSA_PURE_SHA2_256S") as v:
                if not v.verify_with_ctx_str(m, s, ctx, bytes.fromhex(pub["slh_dsa"])):
                    return "SLH-DSA part invalid (liboqs)"
        return None


def key_id(pub):
    return hashlib.sha256(jcs({"ed25519": pub["ed25519"], "slh_dsa": pub["slh_dsa"]}).encode()).hexdigest()


def check_signatures(records):
    v2 = [r for r in records if r.get("v") == 2]
    if not v2:
        print("signatures: no v2 seals yet")
        return
    S = Signatures()
    if not os.path.exists(os.path.join(KEYS, "root.json")):
        fail("keys/root.json is missing"); return
    root = load(os.path.join(KEYS, "root.json"))
    if key_id(root) != ROOT_FINGERPRINT:
        fail("keys/root.json is not Bastion's root key (fingerprint differs)"); return
    if key_id(root)[:16] != root["key_id"]:
        fail("root key_id does not match its keys"); return
    err = S.verify({k: v for k, v in root.items() if k != "autofirma"}, root["autofirma"], root, "raiz")
    if err:
        fail(f"root self-signature: {err}"); return
    revocations = {}
    rp = os.path.join(KEYS, "revocations.json")
    if os.path.exists(rp):
        for kid, rev in load(rp).items():
            e = S.verify({k: v for k, v in rev.items() if k != "firma_raiz"}, rev["firma_raiz"], root, "revocacion")
            if e:
                fail(f"revocation of {kid}: {e}")
            else:
                revocations[rev["key_id_revocada"]] = rev["fecha"]
    certs, ok = {}, 0
    for r in v2:
        kid = r.get("key_id")
        if kid not in certs:
            cp = os.path.join(KEYS, "certificates", f"{kid}.json")
            if not os.path.exists(cp):
                fail(f"{r['fecha_utc']}: certificate of key {kid} is missing"); certs[kid] = None; continue
            cert = load(cp)
            e = None
            if cert.get("raiz_key_id") != root["key_id"] or cert["clave"]["key_id"] != kid or key_id(cert["clave"])[:16] != kid:
                e = "certificate does not match the root or the key"
            e = e or S.verify({k: v for k, v in cert.items() if k != "firma_raiz"}, cert["firma_raiz"], root, "certificado")
            if e:
                fail(f"certificate {kid}: {e}")
            certs[kid] = None if e else cert
        cert = certs[kid]
        if cert is None:
            if os.path.exists(os.path.join(KEYS, "certificates", f"{kid}.json")):
                fail(f"{r['fecha_utc']}: no valid certificate for key {kid}")
            continue
        at = r["sellado_en"].replace("+00:00", "Z")[:19]
        if not (cert["valida_desde"][:19] <= at <= cert["valida_hasta"][:19]):
            fail(f"{r['fecha_utc']}: sealed outside the validity of key {kid}"); continue
        if kid in revocations and at >= revocations[kid][:19]:
            fail(f"{r['fecha_utc']}: sealed after key {kid} was revoked"); continue
        sp = os.path.join(SIGNATURES, f"{r['fecha_utc']}.json")
        if not os.path.exists(sp):
            fail(f"{r['fecha_utc']}: signature file is missing"); continue
        doc = load(sp)
        if doc.get("hash_dia") != r["hash_dia"]:
            fail(f"{r['fecha_utc']}: signature file is for another seal"); continue
        e = S.verify(r, doc["firma"], cert["clave"], "sello")
        if e:
            fail(f"{r['fecha_utc']}: {e}"); continue
        ok += 1
    print(f"signatures: {ok}/{len(v2)} v2 seals valid (Ed25519 + SLH-DSA, {S.impl}); root {root['key_id']}")


# ---------- 3. Merkle (RFC 6962 tree, with domain separation) ----------
def _h(b):
    return hashlib.sha256(b).digest()


def leaf(row):
    return _h(b"\x00" + jcs({k: v for k, v in row.items() if k not in ("recorded_at", "sealed_at")}).encode())


def mth(hs):
    n = len(hs)
    if n == 0:
        return _h(b"")
    if n == 1:
        return hs[0]
    k = 1
    while k * 2 < n:
        k *= 2
    return _h(b"\x01" + mth(hs[:k]) + mth(hs[k:]))


def engine_leaf(engine, n, root):
    return _h(b"\x02" + jcs({"motor": engine, "filas": n, "raiz": root.hex()}).encode())


def cut_root(schema, cut, n_engines, n_rows, root):
    return _h(b"\x03" + jcs({"schema": schema, "corte": cut, "motores": n_engines, "filas": n_rows, "raiz": root.hex()}).encode())


def climb(node, path):
    for side, sib in path:
        node = _h(b"\x01" + bytes.fromhex(sib) + node) if side == "L" else _h(b"\x01" + node + bytes.fromhex(sib))
    return node


def merkle_from_rows(path, schema):
    by_engine, cut = {}, None
    for line in open(path, encoding="utf-8"):
        if line.strip():
            r = json.loads(line)
            cut = cut or r["corte"]
            by_engine.setdefault(r["motor"], []).append(r)
    leaves, total = [], 0
    for e in sorted(by_engine):
        rows = sorted(by_engine[e], key=lambda r: r["evidence_id"])
        leaves.append(engine_leaf(e, len(rows), mth([leaf(r) for r in rows])))
        total += len(rows)
    return cut_root(schema, cut, len(leaves), total, mth(leaves)).hex(), total, len(leaves)


def seal_for(records, date):
    return next((r for r in records if r["fecha_utc"] == date), None)


def check_cut(records, folder):
    date = os.path.basename(os.path.normpath(folder)).replace("date=", "")
    seal = seal_for(records, date)
    if seal is None:
        fail(f"no seal for {date}"); return
    man_path = os.path.join(folder, "manifest.json")
    if sha256_file(man_path) != seal["manifest_sha256"]:
        fail(f"cut {date}: manifest does not match the seal"); return
    man = load(man_path)
    bad = [a["ruta"] for a in man["archivos"]
           if not os.path.exists(os.path.join(folder, a["ruta"])) or sha256_file(os.path.join(folder, a["ruta"])) != a["sha256"]]
    for b in bad[:20]:
        fail(f"cut {date}: file missing or changed: {b}")
    print(f"cut {date}: manifest matches the seal; {len(man['archivos']) - len(bad)}/{len(man['archivos'])} files intact")
    if seal.get("v") == 2:
        rows = os.path.join(folder, "v2", "filas.jsonl")
        root, n, e = merkle_from_rows(rows, seal["merkle"]["schema"])
        if (root, n, e) != (seal["merkle"]["raiz_corte"], seal["merkle"]["filas"], seal["merkle"]["motores"]):
            fail(f"cut {date}: Merkle root of the rows does not match the seal")
        else:
            print(f"cut {date}: Merkle root of {n} rows in {e} engines matches the seal")


def check_proof(records, path):
    p = load(path)
    r_engine = climb(leaf(p["fila"]), p["camino_motor"])
    r_lib = climb(engine_leaf(p["motor"]["motor"], p["motor"]["filas"], r_engine), p["camino_biblioteca"])
    root = cut_root(p["schema"], p["corte"], p["motores"], p["filas_total"], r_lib).hex()
    seal = next((r for r in records if r.get("v") == 2 and r["merkle"]["raiz_corte"] == root), None)
    if seal is None:
        fail(f"proof: row {p['fila']['evidence_id'][:16]}… leads to a root that no v2 seal contains")
    else:
        print(f"proof: row {p['fila']['evidence_id'][:16]}… is in the cut sealed on {seal['fecha_utc']}")


# ---------- 4. Bitcoin anchors (OpenTimestamps) ----------
def get(url):
    with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "bastion-verify"}), timeout=20) as r:
        return r.read().decode()


def check_ots(records):
    try:
        from opentimestamps.core.timestamp import DetachedTimestampFile
        from opentimestamps.core.serialize import StreamDeserializationContext
        from opentimestamps.core.notary import BitcoinBlockHeaderAttestation, PendingAttestation
    except ImportError:
        raise SystemExit("Bitcoin anchors need: pip install opentimestamps")
    if not os.path.isdir(OTS_DIR):
        print("anchors: none published yet"); return
    confirmed = pending = 0
    for name in sorted(n for n in os.listdir(OTS_DIR) if n.endswith(".ots")):
        target = os.path.join(OTS_DIR, name[:-4])
        if name.startswith("sello_"):   # copy of a daily seal: must equal its line in the chain
            s = load(target)
            if seal_for(records, s["fecha_utc"]) != s:
                fail(f"anchor {name}: the anchored seal differs from the chain"); continue
        elif name.startswith("cadena_v1_"):   # the whole v1 history, anchored once: must be the start of the chain
            old = [json.loads(l) for l in open(target, encoding="utf-8") if l.strip()]
            if old != records[:len(old)]:
                fail(f"anchor {name}: the anchored history differs from the chain"); continue
        with open(os.path.join(OTS_DIR, name), "rb") as f:
            ts = DetachedTimestampFile.deserialize(StreamDeserializationContext(f))
        if ts.file_digest.hex() != sha256_file(target):
            fail(f"anchor {name}: proof is for another file"); continue
        blocks = []
        for msg, att in ts.timestamp.all_attestations():
            if isinstance(att, BitcoinBlockHeaderAttestation):
                want, seen = msg[::-1].hex(), {}
                for ex, base in EXPLORERS.items():
                    try:
                        seen[ex] = json.loads(get(f"{base}/block/{get(f'{base}/block-height/{att.height}').strip()}"))["merkle_root"]
                    except Exception:
                        seen[ex] = None
                if any(v and v != want for v in seen.values()):
                    fail(f"anchor {name}: block {att.height} does not contain this proof"); blocks = None; break
                if not any(seen.values()):
                    fail(f"anchor {name}: could not reach any block explorer to check block {att.height}"); blocks = None; break
                blocks.append(att.height)
        if blocks is None:
            continue
        if blocks:
            confirmed += 1
        else:
            pending += 1
    print(f"anchors: {confirmed} in Bitcoin, {pending} still pending (a proof enters a block a few hours after sealing)")


# ---------- 5. test vectors ----------
def _apply(base, op):
    path = os.path.join(base, op["file"])
    kind = op["op"]
    if kind == "delete_file":
        os.remove(path); return
    if kind == "replace_file":
        shutil.copyfile(os.path.join(base, op["from"]), path); return
    if kind == "append_bytes":
        with open(path, "ab") as f:
            f.write(op["bytes"].encode()); return
    if kind in ("set_line_field", "delete_line"):
        lines = [l for l in open(path, encoding="utf-8").read().split("\n") if l.strip()]
        if kind == "delete_line":
            del lines[op["line"]]
        else:
            obj = json.loads(lines[op["line"]])
            node = obj
            for k in op["pointer"][:-1]:
                node = node[k]
            node[op["pointer"][-1]] = op["value"]
            lines[op["line"]] = json.dumps(obj, ensure_ascii=False)
        open(path, "w", encoding="utf-8").write("\n".join(lines) + "\n"); return
    if kind == "append_line":
        with open(path, "a", encoding="utf-8") as f:
            f.write(json.dumps(op["value"]) + "\n"); return
    obj = load(path)
    if kind == "rehash_manifest":   # the attacker also rewrites the manifest entry of a file he changed
        for a in obj["archivos"]:
            if a["ruta"] == op["entry"]:
                a["sha256"] = sha256_file(os.path.join(os.path.dirname(path), a["ruta"]))
        json.dump(obj, open(path, "w", encoding="utf-8"), indent=1, ensure_ascii=False)
        return
    node = obj
    for k in op["pointer"][:-1]:
        node = node[k]
    last = op["pointer"][-1]
    if kind == "flip_hex":
        b = bytearray.fromhex(node[last]); b[op["byte"]] ^= 1; node[last] = b.hex()
    elif kind == "flip_b64":
        b = bytearray(base64.b64decode(node[last])); b[op["byte"]] ^= 1; node[last] = base64.b64encode(bytes(b)).decode()
    elif kind == "set":
        node[last] = op["value"]
    else:
        raise ValueError(kind)
    json.dump(obj, open(path, "w", encoding="utf-8"), indent=1, ensure_ascii=False)


def run_vectors():
    import contextlib, io, tempfile
    tv = os.path.join(HERE, "test-vectors")
    spec = load(os.path.join(tv, "cases.json"))
    passed = 0
    for case in spec["cases"]:
        with tempfile.TemporaryDirectory() as tmp:
            base = os.path.join(tmp, "base")
            shutil.copytree(os.path.join(tv, "base"), base)
            for op in case.get("patch", []):
                _apply(base, op)
            use_base(base, spec["test_root_fingerprint"])
            failures.clear()
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                records = check_chain()
                check_signatures(records)
                if case.get("cut"):
                    check_cut(records, os.path.join(base, case["cut"]))
                if case.get("proof"):
                    check_proof(records, os.path.join(base, case["proof"]))
            text = out.getvalue()
            got = "invalid" if failures else ("warning" if "WARN" in text else "valid")
            ok = got == case["expect"] and case.get("message", "") in text
            passed += ok
            print(f"{'ok  ' if ok else 'BAD '} {case['name']}: expected {case['expect']}, got {got}"
                  + ("" if ok else f"\n      {(failures or [text.strip()])[0]}"))
    print(f"test vectors: {passed}/{len(spec['cases'])} as expected (test key {spec['test_root_fingerprint'][:16]}, not Bastion's)")
    sys.exit(0 if passed == len(spec["cases"]) else 1)


def main():
    a = sys.argv[1:]
    if "--vectors" in a:
        run_vectors()
    records = check_chain()
    if "--chain-only" not in a:
        check_signatures(records)
    if "--ots" in a:
        check_ots(records)
    if "--cut" in a:
        check_cut(records, a[a.index("--cut") + 1])
    if "--proof" in a:
        check_proof(records, a[a.index("--proof") + 1])
    if "--manifest" in a:
        i = a.index("--manifest")
        seal = seal_for(records, a[i + 2])
        if seal is None or sha256_file(a[i + 1]) != seal["manifest_sha256"]:
            fail(f"manifest for {a[i + 2]} does not match the seal")
        else:
            print(f"manifest for {a[i + 2]}: matches the seal")
    print("RESULT: " + ("all checks passed" if not failures else f"{len(failures)} problem(s)"))
    sys.exit(0 if not failures else 1)


if __name__ == "__main__":
    main()
