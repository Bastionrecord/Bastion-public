# Bastion — public seal record

**Bastion** is a sealed, point-in-time data library on how every bridged and wrapped asset is protected:
who verifies it, who controls it and how much backing there is, date by date.
More at [bastionrecord.com](https://bastionrecord.com).
Bastion is a product of [EMERGE](https://emergedatagroup.com).

This repository holds only what anyone needs to check that our record is never rewritten.
It contains no data from the library itself.

## What is here

| File | What it is |
|---|---|
| `seals/chain.jsonl` | One line per sealed day: the SHA-256 of that day's manifest and the chained day hash. |
| `status.json` | Daily summary: latest seal, days sealed, and how many networks, assets and contracts the library covers. |
| `verify.py` | Checks the whole chain. Python standard library only. |

## How the seal works

Every day the closing state is read on-chain at fixed blocks, written to files, and listed in a manifest
with the SHA-256 of every file. The day is then sealed:

```
hash_dia = SHA-256( hash_dia_anterior + manifest_sha256 )
```

Both inputs are lowercase hex strings; the first day's `hash_dia_anterior` is 64 zeros.
Changing anything in a past day would change its manifest hash and break every later seal.
Seals are published here the day after the closing state they describe (T+1 = one day later).

Field names are kept exactly as sealed (Spanish): `fecha_utc` (date, UTC), `manifest_sha256`,
`hash_dia_anterior` (previous day hash), `hash_dia` (day hash), `sellado_en` (sealing time, UTC).

## Verify

```
python verify.py
```

If you hold a Bastion delivery, you can also check that its manifest is the one we sealed:

```
python verify.py --manifest path/to/manifest.json 2026-12-10
```

## License and contact

The contents of this repository are released under CC0 1.0 (public domain).
The Bastion library itself is licensed separately.
Contact: [info@bastionrecord.com](mailto:info@bastionrecord.com)
