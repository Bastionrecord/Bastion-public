# Bastion — public seal record

**Bastion** is a sealed, point-in-time data library on how every bridged and wrapped asset is protected:
who verifies it, who controls it and how much backing there is, date by date.
More at [bastionrecord.com](https://bastionrecord.com).
Bastion is a product of [EMERGE](https://emergedatagroup.com).

This repository holds only what anyone needs to check that our record is never rewritten, without trusting us.
It contains no data from the library itself.

## What is here

| Path | What it is |
|---|---|
| `seals/chain.jsonl` | One line per sealed cut: the SHA-256 of its manifest and the chained hash. |
| `seals/signatures/` | The signature of every v2 seal (one file per cut). |
| `seals/ots/` | Bitcoin timestamps (OpenTimestamps) of the seals, and of the full v1 history. |
| `keys/` | Bastion's root public key, the certificates of the signing keys and any revocations. |
| `status.json` | Summary: latest seal, cuts sealed and signed, Bitcoin anchors, and the library's coverage. |
| `verify.py` | Checks all of the above. |
| `test-vectors/` | A sample record signed with a test key, and tampered copies with the result each must give. |

## How the seal works

Each cut, the state is read on-chain at fixed blocks, written to files, and listed in a manifest
with the SHA-256 of every file. The cut is then sealed with one rule, unchanged since the first day:

```
hash_dia = SHA-256( hash_dia_anterior + manifest_sha256 )
```

Both inputs are lowercase hex strings; the first `hash_dia_anterior` is 64 zeros.
Changing anything in a past cut would change its manifest hash and break every later seal.
Seals are published here the day after the state they describe (T+1 = one day later).

**v2 seals** (field `"v": 2`) are lines of the same chain and add:

- `merkle`: the Merkle root of every data row in the cut (RFC 6962 tree with domain separation), with the
  number of rows and engines. Any single row can be proven to belong to the cut without seeing the rest.
- `key_id`: the key that signed the seal. Each seal has a hybrid signature, valid only if both parts are:
  Ed25519 (RFC 8032) and SLH-DSA-SHA2-256s (NIST FIPS 205, category 5), a hash-based scheme designed to
  resist quantum computers. If one scheme were ever broken, the other still protects the record.
- Each signing key is valid for one year and certified by Bastion's root key, which is kept offline.
  The root key fingerprint is written in `verify.py` and published on bastionrecord.com:
  `f1554449c61d8f1035cbcdf08d3c0549efb71dd2bca3e7cf509168683b93a7cb`
- The first v2 seal links to the last v1 seal, so its signature also covers the whole v1 history.

Every seal is also timestamped in Bitcoin with OpenTimestamps: proof that it existed, at the latest,
when that Bitcoin block was mined. A timestamp enters a block a few hours after sealing.

Field names are kept exactly as sealed (Spanish): `fecha_utc` (cut, UTC), `manifest_sha256`,
`hash_dia_anterior` (previous hash), `hash_dia` (hash of the cut), `sellado_en` (sealing time, UTC).

## Verify

```
pip install cryptography slh-dsa          # signatures
pip install liboqs-python                 # recommended: second, independent SLH-DSA check (needs liboqs)
pip install opentimestamps                # Bitcoin timestamps
python verify.py                          # chain, signatures and certificates
python verify.py --ots                    # also the Bitcoin timestamps
python verify.py --chain-only             # chain only, Python standard library
python verify.py --vectors                # test vectors: shows that tampering is detected
```

If you hold a Bastion delivery:

```
python verify.py --cut path/to/date=2026-12-24             # every file, the manifest and the Merkle root
python verify.py --proof path/to/proof.json                # one row and its inclusion proof
python verify.py --manifest path/to/manifest.json 2026-12-10
```

`verify.py` exits with code 0 only if everything it checked is valid.

## License and contact

The contents of this repository are released under CC0 1.0 (public domain).
The Bastion library itself is licensed separately.
Contact: [info@bastionrecord.com](mailto:info@bastionrecord.com)
