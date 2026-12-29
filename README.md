# kxco-pq-verifiers

**Four languages. One wire format. Signatures interchange.**

Receiver-side verifier implementations of the KXCO hybrid HMAC and ML-DSA webhook signature scheme, ML-DSA-87 and ML-DSA-65 (FIPS 204). Every implementation verifies the same `vectors/vectors.json` against the same envelope format. Banks live in Go and Java. Fintech ops live in Python. Systems integrators live in Rust. A JavaScript-only verifier locks out the institutional buyer. This repo closes that gap.

[![cross-language CI](https://github.com/KnightsbridgeAIQ/kxco-pq-verifiers/actions/workflows/cross-lang.yml/badge.svg)](https://github.com/KnightsbridgeAIQ/kxco-pq-verifiers/actions/workflows/cross-lang.yml)
[![npm](https://img.shields.io/npm/v/kxco-post-quantum?label=npm)](https://www.npmjs.com/package/kxco-post-quantum)
[![PyPI](https://img.shields.io/pypi/v/kxco-verify?label=pypi)](https://pypi.org/project/kxco-verify/)
[![crates.io](https://img.shields.io/crates/v/kxco-verify?label=crates.io)](https://crates.io/crates/kxco-verify)
[![Go module](https://img.shields.io/badge/go.mod-v1.3.1-007d9c?logo=go)](https://pkg.go.dev/go.kxco.ai/verifiers)
[![live](https://img.shields.io/website?url=https%3A%2F%2Fchain.kxco.ai%2Fwallet%2Fverify&up_message=live&up_color=brightgreen&down_message=down&down_color=red&label=production)](https://chain.kxco.ai/wallet/verify)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/18613/badge)](https://www.bestpractices.dev/projects/18613)

## Install in your language

```bash
# JavaScript / TypeScript
npm install kxco-post-quantum

# Python
pip install kxco-verify

# Rust
cargo add kxco-verify

# Go
go get go.kxco.ai/verifiers@latest
```

## Verify a real KXCO production webhook

The KXCO platform publishes its ML-DSA-87 identity key at https://chain.kxco.ai/wallet/api/.well-known/kxco-pq-pubkey. Pin the `kid` and `publicKey`, then verify any inbound delivery offline in the language of your choice.

The current production kid is **`1fd9ed3b769c28fc`** (ML-DSA-87, a 2592-byte key). Fetch the matching `publicKey` from the well-known endpoint on first integration. The same endpoint lists the earlier ML-DSA-65 key, kid `aa29f37ab7f4b2cf`, as verify-only. In Go, Python and Rust, `PinnedKids` / `pinned_kids` can hold both keys while a receiver moves from one to the other.

### JavaScript

```js
import { webhook } from 'kxco-post-quantum'

const PINNED_KID    = '1fd9ed3b769c28fc'
const PINNED_PUBKEY = Buffer.from(process.env.KXCO_PUBLIC_KEY_HEX, 'hex')

const r = webhook.verifyDelivery({
  headers,
  rawBody:     req.rawBody,
  pqPublicKey: PINNED_PUBKEY,
  pinnedKid:   PINNED_KID,
})
if (!r.pqOk || !r.timestampOk || !r.kidOk) return res.status(401).end()
```

### Python

```python
import kxco_verify as kx
import os

PINNED_KID    = "1fd9ed3b769c28fc"
PINNED_PUBKEY = bytes.fromhex(os.environ["KXCO_PUBLIC_KEY_HEX"])

r = kx.verify_delivery(
    headers=lower_case_headers,
    raw_body=raw_body,
    pq_public_key=PINNED_PUBKEY,
    pinned_kid=PINNED_KID,
)
if not r.ok:
    return 401
```

### Rust

```rust
use kxco_verify::{verify_delivery, VerifyDeliveryArgs};

let result = verify_delivery(VerifyDeliveryArgs {
    headers:        &headers_map,
    raw_body:       &body,
    pq_public_key:  Some(&pinned_pubkey),
    pinned_kid:     Some("1fd9ed3b769c28fc"),
    pinned_kids:    None,
    hmac_secret:    None,
    window_seconds: 0,
    now_unix:       chrono::Utc::now().timestamp(),
});
if !result.ok() {
    return StatusCode::UNAUTHORIZED;
}
```

### Go

```go
import kxcoverify "go.kxco.ai/verifiers"

var PinnedKid = "1fd9ed3b769c28fc"

result, err := kxcoverify.VerifyDelivery(kxcoverify.VerifyDeliveryArgs{
    Headers:     headers,
    RawBody:     body,
    PQPublicKey: pinnedPubkey,
    PinnedKid:   PinnedKid,
})
if err != nil || !result.Ok() {
    return http.StatusUnauthorized
}
```

## Wire format

All four implementations agree on a single envelope:

```
Envelope:               timestamp + "." + raw_body
X-KXCO-Signature:       sha256=<HMAC-SHA-256 hex>
X-KXCO-PQ-Signature:    ml-dsa-87=<ML-DSA-87 hex, 9254 chars>
                     or ml-dsa-65=<ML-DSA-65 hex, 6618 chars>
X-KXCO-PQ-Kid:          16-hex SHA-256 prefix of the platform public key
X-KXCO-Timestamp:       Unix seconds
```

The pinned public key decides the ML-DSA parameter set: 2592 bytes is ML-DSA-87 and 1952 bytes is ML-DSA-65; any other size is refused. The signature must be the size of that set (4627 or 3309 bytes). A header prefix that names the other set from the key's is refused. An ML-DSA-65 key also takes a bare hex value. An ML-DSA-87 key takes only `ml-dsa-87=`, and bare hex under it is refused, as in `kxco-post-quantum` 1.8.0 and later.

Either signature alone is sufficient; verifying both is defence-in-depth. The HMAC layer covers ecosystem compatibility; the ML-DSA layer covers non-repudiation and post-quantum forgery resistance.

Default replay window: 5 minutes. Configurable.

### Envelope v2 (opt-in, from 1.3.0)

The v1 envelope signs the timestamp and body only. Envelope v2 also signs the event, the delivery id and the signing context, so none of them can be changed without breaking the signature. A sender opts in per delivery with `X-KXCO-Envelope: v2`:

```
"kxco-v2\n" + context + "\n" + timestamp + "\n" + event + "\n" + delivery_id + "\n" + raw_body
```

- `context` is `webhook` for an inbound webhook or `response` for a signed API response. The receiver decides it; it is never read from the request.
- `event` and `delivery_id` are the `X-KXCO-Event` and `X-KXCO-Delivery` values, empty when absent, printable ASCII only.
- Under v2, `X-KXCO-Signature` must carry `sha256=` and `X-KXCO-PQ-Signature` must carry its `ml-dsa-87=` or `ml-dsa-65=` prefix.
- A delivery with no `X-KXCO-Envelope` header is checked as v1, exactly as before. Any value other than `v2` does not verify.
- A receiver that knows its sender uses v2 should refuse v1: Go `Envelope: "v2"`, Python `envelope="v2"`, Rust `EnvelopePolicy::V2Only` with `verify_delivery_with`. The default accepts both, so existing integrations keep working; the protection applies once both sides use v2.

The envelope is the same in `kxco-post-quantum` 1.16.0 and `kxco-post-quantum-webhook` 1.5.0 and later. `vectors/vectors.json` carries shared vectors in `webhook_envelope_v2`.

### Pinned kid and key

From 1.3.0 a pinned kid counts only when it is the fingerprint of the key it pins (the first 8 bytes of SHA-256 of the key, as hex). A single pinned kid that is not `fingerprint(public_key)` gives `kid_ok` false, and a `pinned_kids` entry whose kid is not its key's fingerprint never matches. Pin the kid published at `/.well-known/kxco-pq-pubkey` with its key, or compute it with `fingerprint`.

## Shared test vectors

[`vectors/vectors.json`](./vectors/vectors.json) — deterministic checks across:

- `deriveSeed` (HKDF-SHA-512)
- `mlDsa.keypairFromMaster` (FIPS 204)
- `mlDsa.sign` round-trip
- `mlKem.keypairFromMaster` (FIPS 203)
- `mlKem.encapsulate` round-trip
- `fingerprint` (16-hex kid)
- `webhook.envelope` / `webhook.hmacHex` / hybrid round-trip
- `ml_dsa_verify`: ML-DSA-87 and ML-DSA-65 signatures over the webhook envelope, including the refusals (tampered signature, altered message, wrong key, wrong key or signature size, and a key of one set presented with the other set's signature or prefix)
- `webhook_envelope_v2`: envelope v2 bytes, HMAC and ML-DSA signatures of both sets, the refusals (changed event, delivery id, body or context, a v1 signature presented as v2, missing prefixes), and kid-to-key binding

Every language's test suite asserts identical bytes against this file. Cross-language compatibility is enforced by CI on every push.

## Why each underlying library

| Language    | PQC library | Why |
|-------------|-------------|-----|
| JavaScript  | `@noble/post-quantum` | Pure JS, no native deps. Maintainer self-audited; no third-party audit (see the note below). |
| Python      | `liboqs-python` or `pqcrypto` | Open Quantum Safe / NIST round-finalist implementation, lazy backend detection. |
| Rust        | `fips204` | Pure-Rust FIPS 204 implementation. No CGo or liboqs build step. |
| Go          | `cloudflare/circl/sign/mldsa/mldsa87`, `mldsa65` | Cloudflare's CIRCL cryptography library. Pure Go. |

**On audit status.** None of the four ML-DSA implementations above carries a third-party audit that we can cite. `@noble/post-quantum` has been self-audited by its maintainer; Cure53's 2023 NDS-01 audit of the `@noble` ecosystem covered `ciphers`, `curves` and `hashes`, and did **not** cover the post-quantum package. Earlier revisions of this table stated otherwise, and that was wrong. What this package does give you is cross-implementation agreement: a payload signed in any one language verifies in every other, asserted byte-for-byte against `vectors/vectors.json` in CI on every push. That is a real property, and it is a different property from an audit. Judge it on its own terms.

## Verify a release

Every GitHub release carries the package its registry serves (Go module zip, Python wheel and sdist, Rust crate) with a Sigstore signature beside it. Before signing, the release workflow checks the package against the registry's hash and against the source at the tag. To check a file you downloaded:

```bash
cosign verify-blob kxco-verify-1.3.0.crate \
  --bundle kxco-verify-1.3.0.crate.sigstore.json \
  --certificate-identity-regexp '^https://github\.com/KnightsbridgeAIQ/kxco-pq-verifiers/\.github/workflows/github-release\.yml@refs/(heads/main|tags/go/v[0-9.]+)$' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

The signature shows that this repository's release workflow checked and signed those bytes. Versions published before 28 December 2026 were signed after they were first published.

## Security

To report a vulnerability, email **security@kxco.ai** with subject `[kxco-pq-verifiers] SECURITY: <one-line summary>`. Do not open a public issue for a security report. Acknowledgement within 2 business days, triage decision within 5. A cross-language verification break, where a payload signed in one language is accepted or rejected inconsistently in another, is in scope and we treat it as a correctness bug in the cryptographic path, not a compatibility nit.

Full policy, including safe harbour for good-faith research and how we prioritise: <https://kxco.ai/security>. See also [`SECURITY.md`](./SECURITY.md).

## License

MIT. See individual language directories for any additional notices required by their dependencies.

## See also

- Main library: [`kxco-post-quantum`](https://www.npmjs.com/package/kxco-post-quantum) on npm
- Live verifier demo: https://chain.kxco.ai/wallet/verify
- Live platform public key: https://chain.kxco.ai/wallet/api/.well-known/kxco-pq-pubkey
- Security architecture: https://chain.kxco.ai/wallet/security
- Post-quantum overview: https://chain.kxco.ai/wallet/post-quantum
- Quantum Index (industry benchmark): https://chain.kxco.ai/wallet/quantum-index
