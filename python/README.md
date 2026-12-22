# kxco-verify (Python)

Receiver-side verifier for the KXCO hybrid HMAC and ML-DSA webhook signature scheme, ML-DSA-87 and ML-DSA-65 (FIPS 204). Wire-format compatible with `kxco-post-quantum` (npm), the Go verifier, and the Rust verifier.

## Install

```bash
pip install kxco-verify           # core (HMAC, envelope, fingerprint)
pip install kxco-verify[oqs]      # adds liboqs-python for ML-DSA
pip install kxco-verify[pqcrypto] # adds pqcrypto for ML-DSA
```

The HMAC, envelope, fingerprint, and timestamp paths use only the Python standard library. ML-DSA verification is lazy-loaded: it only requires a PQC backend when `verify_pq` is actually called. The pinned public key decides the parameter set: 2592 bytes is ML-DSA-87 and 1952 bytes is ML-DSA-65.

## Quick start (FastAPI)

```python
from fastapi import FastAPI, Request, HTTPException
import os
import kxco_verify as kx

PINNED_KID    = "1fd9ed3b769c28fc"  # current KXCO production kid, ML-DSA-87 (refresh from /.well-known if rotated)
PINNED_PUBKEY = bytes.fromhex("...5184 hex chars...")
HMAC_SECRET   = os.environ["KXCO_WEBHOOK_SECRET"].encode()

app = FastAPI()

@app.post("/webhooks/kxco")
async def webhook(request: Request):
    raw_body = await request.body()
    headers = {k.lower(): v for k, v in request.headers.items()}

    result = kx.verify_delivery(
        headers=headers,
        raw_body=raw_body,
        hmac_secret=HMAC_SECRET,
        pq_public_key=PINNED_PUBKEY,
        pinned_kid=PINNED_KID,
    )
    if not result.ok:
        raise HTTPException(401, "invalid signature")

    return {"ok": True}
```

## Envelope v2 and pinned kids (1.3.0)

A delivery carrying `X-KXCO-Envelope: v2` is checked as envelope v2, which also signs the event, delivery id and context. `verify_delivery(..., envelope="v2")` refuses v1 deliveries once your sender uses v2, and `context="response"` checks a signed API response. `envelope_v2`, `verify_hmac_v2` and `verify_pq_v2` expose the pieces, and `VerifyResult.envelope` says which envelope was used. A pinned kid must be `fingerprint(key)` of the key it pins. Header values that are not ASCII return `False` instead of raising. See the root README for details.

## Running tests

```bash
cd python
python test_kxco_verify.py
```

Expected: `All 11 vector tests passed.` Without an ML-DSA backend installed, the cryptographic ML-DSA cases are reported as `SKIP`; set `KXCO_REQUIRE_PQ_BACKEND=1` to make a missing backend fail instead.

This verifies that the Python implementation produces identical outputs to `vectors.json` — the same file used by the JavaScript, Go, and Rust verifiers.

## License

MIT.
