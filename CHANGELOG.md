# Changelog

All notable changes to the multi-language verifiers are documented here.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/);
each language uses its own SemVer line.

## [Go 1.3.1, Python 1.3.2, Rust 1.3.1] 2026-12-30

Security update, recommended for everyone who verifies webhooks. Advisory: GHSA-rc24-6w94-2jgx.

### Security
- **HMAC verification requires a non-empty secret.** The HMAC check now fails for an empty secret, under both envelopes, in all three languages. Earlier versions accepted one (`[]byte("")` in Go, `b""` in Python, `Some(b"")` in Rust), and a delivery passes when either signature is valid, so a service running without its secret set could accept a delivery from anyone, including with an ML-DSA key pinned. If your secret is set, verification works exactly as before.
- **The Go README example checks the secret at startup.** If your code is based on the earlier example, add the same check.

### Tests
- Each language has a new test for an empty secret.

## [Unreleased] CI and tooling, 2026-12-23

No change to any verifier's behaviour, so nothing is released.

- **Signed GitHub releases.** GitHub releases stopped at 1.1.0 and carried no files, although later versions were on the Go proxy, PyPI and crates.io. `github-release.yml` gives every version a release with the published package and a Sigstore signature, after checking the package against the registry's hash and the source at its tag. The README shows how to verify one.
- **Go: `go.sum` is committed.** It was missing, and CI passed only because `go mod tidy` wrote one before each build, so the module hashes were never checked against a committed record. CI now runs `go mod tidy -diff` and `go mod verify`, which fail instead of rewriting, then `gofmt` and `go vet`. `verifier.go` and `verifier_test.go` are gofmt-formatted (alignment only).
- **Linters in CI.** Go: `gofmt` and `go vet`. Python: Ruff with pycodestyle, pyflakes and bugbear (`[tool.ruff]` in `pyproject.toml`); its one finding, a `warnings.warn` without `stacklevel`, is fixed. Rust: `cargo clippy -D warnings`, already clean.
- **Python is tested on every version it claims.** `requires-python` is `>=3.9`, but CI ran 3.10 to 3.12. CI now covers 3.9 to 3.14, with 3.9 in the official image because GitHub's current runners no longer offer it, and all 15 vectors pass on each.
- **Pinned installs.** The ML-DSA backend and Ruff (`requirements-ci.txt`) and the build tool (`requirements-build.txt`) are installed with `--require-hashes`. The publish workflow installs the backend and sets `KXCO_REQUIRE_PQ_BACKEND`, so a release can no longer be published with its ML-DSA cases skipped.
- **The JavaScript job checks the vectors.** It installed `kxco-post-quantum@latest` with no lockfile and only imported it. It now runs all 26 shared vectors (fingerprints, both envelopes, HMAC and ML-DSA verification) through a locked `kxco-post-quantum`, and Dependabot proposes each new release.
- **Go: fuzz tests.** `FuzzVerifyDelivery` feeds arbitrary headers and bodies to `VerifyDelivery` under a key and secret the fuzzer does not hold: nothing may panic and nothing may be accepted. `FuzzEnvelopeV2Unambiguous` checks that every accepted v2 envelope splits back into the fields it was built from. CI runs both on every push.
- **Actions pinned by commit**, as in the other KXCO repositories, and the OpenSSF Scorecard workflow added. The vectors job now says what it does: every job reads the one `vectors/vectors.json`, and it records that file's hash.

## [Python 1.3.1] 2026-12-23

### Changed
- **The `oqs` extra admits liboqs-python 0.17.** The bound moves from `>=0.16.0,<0.17` to `>=0.16.0,<0.18`. 0.17.0 keeps every ML-DSA identifier, adds the `ML-DSA-*-extmu` variants, removes MQOM v2 and turns Classic McEliece off by default; none of those is used here. All 15 vector tests pass with the `oqs` backend on liboqs 0.17.0. The bound stays, so the next minor release is admitted only once it is checked the same way.

### Repository
- `cross-lang.yml` declares `permissions: contents: read`: no job pushes, comments or publishes, and the `GITHUB_TOKEN` now cannot. The JavaScript job runs on Node 24, was Node 20, which reached end of life in April 2026 and is below `kxco-post-quantum`'s floor of Node 22.12.
- `rust/examples/bench.rs` draws a fresh HMAC secret on each run instead of using one written into the source. It is a benchmark and never shipped in a build.

## [Go 1.3.0, Python 1.3.0, Rust 1.3.0] 2026-12-22

### Added
- **Envelope v2, opt-in.** A delivery carrying `X-KXCO-Envelope: v2` is verified over `"kxco-v2\n" + context + "\n" + timestamp + "\n" + event + "\n" + delivery_id + "\n" + raw_body`, so the `X-KXCO-Event` and `X-KXCO-Delivery` values and the signing context (`webhook` or `response`) are signed with the body. Under v2 both signature headers must carry their prefix. New functions: Go `EnvelopeV2`, `VerifyHMACV2`, `VerifyPQV2`; Python `envelope_v2`, `verify_hmac_v2`, `verify_pq_v2`; Rust `envelope_v2`, `verify_hmac_v2`, `verify_pq_v2`, `verify_delivery_with` with `VerifyOptions`, `EnvelopePolicy`, `EnvelopeKind` and `DeliveryOutcome`.
- A v2-only receiver policy: Go `VerifyDeliveryArgs.Envelope = "v2"`, Python `verify_delivery(..., envelope="v2")`, Rust `EnvelopePolicy::V2Only`. A v1 delivery then does not verify. A receiver context: Go `Context`, Python `context=`, Rust `VerifyOptions::context`, default `"webhook"`.
- Go `Result.Envelope` and Python `VerifyResult.envelope` report the envelope used (`"v1"`, `"v2"`, or `"unsupported"`).
- `vectors/vectors.json`: new `webhook_envelope_v2` section (envelope bytes, HMAC and ML-DSA-87 and ML-DSA-65 signatures, 12 verification cases, 3 kid-binding cases), generated by the same code as `kxco-post-quantum` 1.16.0. Added before `webhook_hybrid_roundtrip`; no existing line changed.

### Changed
- **A pinned kid must be the fingerprint of the key it pins.** In single-key mode `kid_ok` is false when the pinned kid is not `fingerprint(public_key)`; in multi-kid mode an entry whose kid is not its key's fingerprint never matches. Before, the kid was compared with the header only, so a pin could name one key's kid against a different key. Receivers that pin the published kid with its key see no change; receivers that pinned a label in place of the fingerprint must pin the fingerprint.
- A delivery whose `X-KXCO-Envelope` holds a value other than `v2` does not verify (Go also returns an error). With no header, verification is v1, unchanged.
- Python: `verify_hmac`, `kid_equals` and `verify_delivery` return `False` for header values that are not ASCII instead of raising `TypeError`.
- Python: the key-rotation playbook link points at `KnightsbridgeAIQ/kxco-pq-webhook`.

### Security
- Thanks to iblitzc0de for reporting these issues responsibly.

## [Go 1.2.2, Python 1.2.2, Rust 1.2.2] 2026-10-09

### Changed
- **An ML-DSA-87 key takes only the `ml-dsa-87=` header form.** `X-KXCO-PQ-Signature` in bare hex under an ML-DSA-87 key is now refused: Go `VerifyPQ` returns an error, Python `verify_pq` and Rust `verify_pq` return false. This is the rule `kxco-post-quantum` 1.8.0 and later and `kxco-post-quantum-webhook` apply, so a delivery now gets the same answer from every KXCO verifier. Before, these verifiers took the set from the key and accepted the bare form. KXCO's own signers always write the prefix. An ML-DSA-65 key still takes the bare hex value, and every ML-DSA-65 result is unchanged.
- `vectors/vectors.json`: the case "ML-DSA-87 valid, bare hex" is renamed "ML-DSA-87 valid signature, bare hex (refused: an ML-DSA-87 key takes only ml-dsa-87=)" and now expects a refusal. "ML-DSA-87 key with ML-DSA-65 signature, bare hex" is still refused, now for the same reason. The section description states the rule. No other case changed.

## [Go 1.2.1, Python 1.2.1, Rust 1.2.1] 2026-10-07

These releases carry the ML-DSA-87 verification added in 1.2.0. Verification behaviour is identical to 1.2.0: only documentation and package metadata changed.

### Changed
- Package descriptions, READMEs and the crate, package and module documentation name ML-DSA-87 first: "ML-DSA-87 and ML-DSA-65 (FIPS 204)". Wire-format listings show the `ml-dsa-87=` header before `ml-dsa-65=`.
- The root, Go and Python READMEs give the current production kid, `1fd9ed3b769c28fc` (ML-DSA-87). The well-known endpoint lists the earlier ML-DSA-65 kid, `aa29f37ab7f4b2cf`, as verify-only.
- `Cargo.toml` and `pyproject.toml` give the repository as `https://github.com/KnightsbridgeAIQ/kxco-pq-verifiers`. The setup notes in the publish workflows name the same repository for crates.io and PyPI Trusted Publishing.
- The READMEs name the npm package as `kxco-post-quantum`.
- The Rust README asks for `kxco-verify = "1.2"`, the first line that verifies ML-DSA-87.

### Fixed
- The Rust examples in the READMEs compile against 1.2. The quick start sets `pinned_kids`, and the root README example sets every field instead of calling `Default::default()`, which `VerifyDeliveryArgs` does not implement.

## [Go 1.2.0, Python 1.2.0, Rust 1.2.0] 2026-10-05

### Added
- **ML-DSA-87 verification in the Go, Python and Rust verifiers.** The pinned public key decides the parameter set: 1952 bytes is ML-DSA-65, 2592 bytes is ML-DSA-87, and any other size is refused. The signature must be the size of the key's set (3309 or 4627 bytes). `X-KXCO-PQ-Signature` may carry `ml-dsa-87=<hex>`, mirroring `ml-dsa-65=<hex>`; a prefix that names the other set from the key's is refused, and a bare hex value takes its set from the key. `PinnedKids` / `pinned_kids` may hold keys of both sets. No public API changes. ML-DSA-65 results are unchanged, apart from the Python `pqcrypto` fix below.
- `vectors/vectors.json`: new `ml_dsa_verify` section with 17 cases generated by `kxco-post-quantum` 1.7.9 (`mlDsa87.keypairFromMaster`, `mlDsa87.sign`, and `webhook.pqSign` for ML-DSA-65): valid signatures of both sets with and without a prefix, a bit-flipped signature, an altered message, a wrong key, truncated and extended signatures and keys, and each set's key presented with the other set's signature or prefix. Added between `webhook_hmac` and `webhook_hybrid_roundtrip`; no existing line changed.
- Tests in each language: one vector test over every `ml_dsa_verify` case, and a delivery test with a rotation set holding one key of each set.

### Changed
- Go: `VerifyPQ` returns an error when the header prefix names a different parameter set from the key. Before, such a header failed hex decoding, which was also an error. The error for an unsupported key size now names both accepted sizes.
- Python: the key-size, declared-algorithm and signature-size refusals return `False` before the backend probe, so they no longer raise `RuntimeError` when no ML-DSA backend is installed. Well-formed input with no backend still raises.
- CI: the Python job installs `pqcrypto==1.0.0` and sets `KXCO_REQUIRE_PQ_BACKEND=1`, so the cryptographic ML-DSA cases run rather than being skipped.

### Fixed
- Python: the `pqcrypto` backend called `verify(public_key, signature + message)`, which matches no released `pqcrypto` API. Both 0.3.x and 1.0.0 take `verify(public_key, message, signature)`, so the call raised internally and `verify_pq` returned `False` for every signature, valid ones included. It now uses the three-argument form and accepts both return conventions (0.3.x returns a bool; 1.0.0 returns `None` and raises on failure). The `oqs` backend was not affected.

## [Rust 1.1.0] — 2026-05-23

### Added
- **`VerifyDeliveryArgs.pinned_kids: Option<&[(&str, &[u8])]>`** — accept a slice of `(kid_hex, pubkey_bytes)` tuples instead of a single `pinned_kid` + `pq_public_key`. The verifier looks up the matching pubkey by the incoming `X-KXCO-PQ-Kid` header. Closes Rust's gap behind the Phase 5 `pinnedKids[]` spec extension in `kxco-post-quantum-webhook` ≥ 0.3.0.
- **`VerifyResult.resolved_kid: Option<String>`** — populated with the matched kid when `pinned_kids` is used and matched; `None` for single-kid mode.
- Mutual-exclusion check: passing both `pinned_kids` and `pq_public_key`/`pinned_kid` panics. Treat as programmer-error precondition.
- Tests: 3 new cases covering mutex enforcement, kid-mismatch handling, kid-match resolution.

### Changed (minor breaking)
- `VerifyResult` **no longer derives `Copy`** because the new `resolved_kid: Option<String>` is owned. Callers who relied on `Copy` should use `.clone()` instead. `Clone`/`PartialEq`/`Eq`/`Debug` derives remain.

### Compatibility
- Singular `pinned_kid` + `pq_public_key` form continues to work unchanged. Zero behaviour change for v1.0.0 callers that don't move `VerifyResult` by value.
- Wire format identical to `kxco-post-quantum-webhook` ≥ 0.3.0 and to the spec in [`docs/webhook-contract.md`](https://github.com/JackKXCO/kxco-post-quantum-webhook/blob/main/docs/webhook-contract.md#key-rotation-and-history).
- Install: `cargo add kxco-verify@1.1.0`

## [Go 1.1.0] — 2026-05-23

### Added
- **`VerifyDeliveryArgs.PinnedKids map[string][]byte`** — accept a map of `{kid_hex: pubkey_bytes}` instead of a single `PinnedKid` + `PQPublicKey`. The verifier looks up the matching pubkey by the incoming `X-KXCO-PQ-Kid` header. Closes Go's gap behind the Phase 5 `pinnedKids[]` spec extension in `kxco-post-quantum-webhook` ≥ 0.3.0.
- **`Result.ResolvedKid`** — populated with the matched kid string when `PinnedKids` is used and matched; empty for single-kid mode.
- Mutual-exclusion check: passing both `PinnedKids` and `PinnedKid`/`PQPublicKey` returns an error.
- Tests: 3 new cases covering mutex enforcement, kid-mismatch handling, kid-match resolution.

### Compatibility
- Singular `PinnedKid` + `PQPublicKey` form continues to work unchanged. Zero behaviour change for v1.0.0 callers.
- Wire format identical to `kxco-post-quantum-webhook` ≥ 0.3.0 and to the spec in [`docs/webhook-contract.md`](https://github.com/JackKXCO/kxco-post-quantum-webhook/blob/main/docs/webhook-contract.md#key-rotation-and-history).
- Install: `go get github.com/JackKXCO/kxco-post-quantum-verifiers/go@v1.1.0`

## [Python 1.1.0] — 2026-05-23

### Added
- **`verify_delivery(..., pinned_kids=...)`** — accept a `Mapping[str, bytes]` of `{kid: pubkey}` instead of a single `pinned_kid` + `pq_public_key`. The verifier looks up the matching pubkey by the incoming `X-KXCO-PQ-Kid` header. Closes Python's gap behind the Phase 5 `pinnedKids[]` spec extension in `kxco-post-quantum-webhook` ≥ 0.3.0.
- **`VerifyResult.resolved_kid`** — populated with the matched kid string when `pinned_kids` is used and matched; `None` for single-kid mode. Useful for logging / metrics during rotation.
- Mutual-exclusion check: passing both `pinned_kids` and `pinned_kid`/`pq_public_key` raises `ValueError`.
- Tests: 3 new cases covering mutex enforcement, kid-mismatch handling, kid-match resolution.

### Compatibility
- Singular `pinned_kid` + `pq_public_key` form continues to work unchanged. Zero behaviour change for 1.0.0 callers.
- Wire format is identical to `kxco-post-quantum-webhook` ≥ 0.3.0 and to the spec in [`docs/webhook-contract.md`](https://github.com/JackKXCO/kxco-post-quantum-webhook/blob/main/docs/webhook-contract.md#key-rotation-and-history).

### Added
- `SECURITY.md` — scope, threat model, disclosure window
- `.github/dependabot.yml` — weekly Mon 06:00 UTC for gomod, pip, cargo, github-actions
- Bench scripts per language (`bench_kxco_verify.py`, `go test -bench`, `cargo run --example bench`)
- Root `README.md` rewritten as the multi-language landing page with badge row
- Trusted Publishing for PyPI (`pypa/gh-action-pypi-publish`) and crates.io
  (`rust-lang/crates-io-auth-action`) — no long-lived token secrets after one-time
  web UI configuration on each registry

### Security
- No cryptographic code changed. Production behaviour is bit-for-bit identical to:
  - JavaScript: `kxco-post-quantum@1.0.3` on npm (separate repo)
  - Python: `kxco-verify@1.0.0` on PyPI
  - Rust: `kxco-verify@1.0.0` on crates.io
  - Go: `kxco-post-quantum-verifiers/go@go/v1.0.0` on proxy.golang.org

## [python/v1.0.0] — 2026-05-21
First Python release. `pip install kxco-verify`. See https://pypi.org/project/kxco-verify/

## [rust/v1.0.0] — 2026-05-21
First Rust release. `cargo add kxco-verify`. See https://crates.io/crates/kxco-verify

## [go/v1.0.0] — 2026-05-21
First Go release. `go get github.com/JackKXCO/kxco-post-quantum-verifiers/go@v1.0.0`.
See https://pkg.go.dev/github.com/JackKXCO/kxco-post-quantum-verifiers/go
