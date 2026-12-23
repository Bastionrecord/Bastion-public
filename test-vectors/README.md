# Test vectors

These files let anyone check that `verify.py` really detects tampering.

Everything here is **invented** and signed with a **test key** created only for these vectors.
It is **not** Bastion's record and **not** Bastion's root key: the real root key fingerprint is the one written in
`verify.py`, and these vectors are only ever checked against the test fingerprint in `cases.json`.

- `base/` is a small valid record: a chain of three seals (two v1, one v2 with a hybrid signature), the test root
  key and signing-key certificate, a sample cut with nine rows, and the inclusion proof of one row.
- `cases.json` lists each case: what is changed in a copy of `base/`, and the result `verify.py` must give
  (`valid`, `invalid` or `warning`).

Run them with:

```
python verify.py --vectors
```

Each case is applied to a temporary copy; `base/` is never modified. The exit code is 0 only if every case gives
its expected result.
