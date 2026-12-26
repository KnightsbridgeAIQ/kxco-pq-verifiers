//! kxco-verify is a receiver-side verifier for the KXCO hybrid HMAC and ML-DSA
//! webhook signature scheme, ML-DSA-87 and ML-DSA-65 (FIPS 204). The
//! receiver's pinned public key decides which parameter set a signature is
//! verified under.
//!
//! Wire-format compatible with `kxco-post-quantum` (npm), the Go verifier,
//! and the Python verifier.
//!
//! ## Wire format
//!
//! ```text
//! Envelope:               timestamp + "." + raw_body
//! X-KXCO-Signature:       sha256=<HMAC-SHA-256 hex>
//! X-KXCO-PQ-Signature:    ml-dsa-87=<ML-DSA-87 hex, 9254 chars>
//!                      or ml-dsa-65=<ML-DSA-65 hex, 6618 chars>
//! X-KXCO-PQ-Kid:          16-hex SHA-256 prefix of the platform public key
//! X-KXCO-Timestamp:       Unix seconds
//! ```
//!
//! From v1.3.0 a delivery carrying `X-KXCO-Envelope: v2` is checked under
//! envelope v2, which also signs the event, delivery id and context; see
//! [`envelope_v2`] and [`verify_delivery_with`]. A pinned kid must be the
//! [`fingerprint`] of the key it pins.

use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

type HmacSha256 = Hmac<Sha256>;

/// Default replay window: a delivery timestamp must be within this many
/// seconds of local clock for the timestamp check to pass.
pub const DEFAULT_REPLAY_WINDOW: i64 = 300;

/// Outcome of a delivery verification. A delivery is acceptable when
/// `(hmac_ok || pq_ok) && timestamp_ok && kid_ok` — see [`VerifyResult::ok`].
///
/// Note: `Copy` was removed in v1.1.0 because [`Self::resolved_kid`] is an
/// owned `Option<String>`. Use `.clone()` if you need to pass the result
/// around by value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyResult {
    pub hmac_ok:      bool,
    pub pq_ok:        bool,
    pub timestamp_ok: bool,
    pub kid_ok:       bool,
    /// Populated when [`VerifyDeliveryArgs::pinned_kids`] is used and the
    /// incoming `X-KXCO-PQ-Kid` header matched one of the pinned entries.
    /// `None` for single-kid mode. Added in v1.1.0.
    pub resolved_kid: Option<String>,
}

impl VerifyResult {
    pub fn ok(&self) -> bool {
        (self.hmac_ok || self.pq_ok) && self.timestamp_ok && self.kid_ok
    }
}

/// Canonical signed envelope: `timestamp + "." + raw_body`.
///
/// Construct from the timestamp header and the **raw** request body bytes as
/// received. Re-serialising a parsed JSON object will not produce the same
/// bytes.
pub fn envelope(timestamp: &str, raw_body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(timestamp.len() + 1 + raw_body.len());
    out.extend_from_slice(timestamp.as_bytes());
    out.push(b'.');
    out.extend_from_slice(raw_body);
    out
}

/// HMAC-SHA-256 of the envelope, hex-encoded. No `sha256=` prefix.
pub fn hmac_hex(secret: &[u8], timestamp: &str, raw_body: &[u8]) -> String {
    let mut mac = HmacSha256::new_from_slice(secret).expect("HMAC keys can be any size");
    mac.update(&envelope(timestamp, raw_body));
    hex::encode(mac.finalize().into_bytes())
}

/// Constant-time HMAC verify. Accepts the header value with or without the
/// `sha256=` prefix.
/// An empty secret never verifies: anyone can compute an HMAC under it.
pub fn verify_hmac(secret: &[u8], timestamp: &str, raw_body: &[u8], sig_header: &str) -> bool {
    if secret.is_empty() {
        return false;
    }
    let expected = format!("sha256={}", hmac_hex(secret, timestamp, raw_body));
    let given = if sig_header.starts_with("sha256=") {
        sig_header.to_string()
    } else {
        format!("sha256={}", sig_header)
    };
    if expected.len() != given.len() {
        return false;
    }
    expected.as_bytes().ct_eq(given.as_bytes()).into()
}

/// Verify the X-KXCO-PQ-Signature ML-DSA signature.
///
/// `public_key` is the raw ML-DSA public key (decoded from the `publicKey`
/// hex field of `/.well-known/kxco-pq-pubkey`) and it decides the parameter
/// set: 1952 bytes is ML-DSA-65 and 2592 bytes is ML-DSA-87. Any other size
/// returns `false`.
///
/// The header value carries an `ml-dsa-87=` or `ml-dsa-65=` prefix naming the
/// key's set. A prefix naming the other parameter set from the key's returns
/// `false`. An ML-DSA-65 key also takes the bare hex, as it always has; an
/// ML-DSA-87 key takes only `ml-dsa-87=`, and bare hex under it returns
/// `false`, as in kxco-post-quantum 1.8.0 and later. A signature that is not
/// the size of the key's set (3309 bytes for ML-DSA-65, 4627 for ML-DSA-87)
/// returns `false`.
///
/// Returns `false` on any error (bad hex, invalid key, signature mismatch).
pub fn verify_pq(public_key: &[u8], timestamp: &str, raw_body: &[u8], sig_header: &str) -> bool {
    verify_pq_message(public_key, &envelope(timestamp, raw_body), sig_header, true)
}

/// The ML-DSA check behind [`verify_pq`] and [`verify_pq_v2`], over `env`.
/// `allow_bare` lets an ML-DSA-65 key take a bare hex header, as v1 always has.
fn verify_pq_message(public_key: &[u8], env: &[u8], sig_header: &str, allow_bare: bool) -> bool {
    use fips204::traits::{SerDes, Verifier};
    use fips204::{ml_dsa_65, ml_dsa_87};

    const PREFIX_65: &str = "ml-dsa-65=";
    const PREFIX_87: &str = "ml-dsa-87=";

    // The key decides the parameter set: FIPS 204 public keys are exactly
    // 1952 bytes (ML-DSA-65) or 2592 bytes (ML-DSA-87).
    let key_prefix = match public_key.len() {
        1952 => PREFIX_65,
        2592 => PREFIX_87,
        _ => return false,
    };

    // A declared algorithm must agree with the key, and an ML-DSA-87 key takes
    // no bare-hex form.
    let hex_sig = match [PREFIX_65, PREFIX_87].into_iter().find(|p| sig_header.starts_with(p)) {
        Some(declared) if declared != key_prefix => return false,
        Some(declared) => &sig_header[declared.len()..],
        None if key_prefix == PREFIX_87 || !allow_bare => return false,
        None => sig_header,
    };
    let sig_bytes = match hex::decode(hex_sig) {
        Ok(b) => b,
        Err(_) => return false,
    };
    // The fixed-size conversions refuse a signature of the wrong size for the
    // key's set.
    if key_prefix == PREFIX_65 {
        let pk_arr: [u8; 1952] = match public_key.try_into() {
            Ok(a) => a,
            Err(_) => return false,
        };
        let sig_arr: [u8; 3309] = match sig_bytes.as_slice().try_into() {
            Ok(a) => a,
            Err(_) => return false,
        };
        let pk = match ml_dsa_65::PublicKey::try_from_bytes(pk_arr) {
            Ok(p) => p,
            Err(_) => return false,
        };
        pk.verify(env, &sig_arr, &[])
    } else {
        let pk_arr: [u8; 2592] = match public_key.try_into() {
            Ok(a) => a,
            Err(_) => return false,
        };
        let sig_arr: [u8; 4627] = match sig_bytes.as_slice().try_into() {
            Ok(a) => a,
            Err(_) => return false,
        };
        let pk = match ml_dsa_87::PublicKey::try_from_bytes(pk_arr) {
            Ok(p) => p,
            Err(_) => return false,
        };
        pk.verify(env, &sig_arr, &[])
    }
}

/// 16-hex kid fingerprint: first 8 bytes of SHA-256 of the public key.
pub fn fingerprint(public_key: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(public_key);
    let digest = h.finalize();
    hex::encode(&digest[..8])
}

/// Constant-time string compare for kid values.
pub fn kid_equals(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.as_bytes().ct_eq(b.as_bytes()).into()
}

/// Inputs to a full delivery verification.
pub struct VerifyDeliveryArgs<'a> {
    pub headers:        &'a dyn Headers,
    pub raw_body:       &'a [u8],
    pub hmac_secret:    Option<&'a [u8]>,
    pub pq_public_key:  Option<&'a [u8]>,
    pub pinned_kid:     Option<&'a str>,
    /// Multi-kid acceptance set: `(kid_hex, pubkey_bytes)` pairs. When set,
    /// the verifier looks up the incoming `X-KXCO-PQ-Kid` header in this
    /// slice and uses the matching pubkey. Mutually exclusive with
    /// [`Self::pq_public_key`]/[`Self::pinned_kid`] — combining them panics.
    ///
    /// Added in v1.1.0 for Phase 5 multi-kid rotation support.
    pub pinned_kids:    Option<&'a [(&'a str, &'a [u8])]>,
    pub window_seconds: i64,
    pub now_unix:       i64,
}

/// Trait for header lookups. Implement on your HTTP framework's header map.
/// All lookups MUST be by lowercase key.
pub trait Headers {
    fn get(&self, key: &str) -> Option<&str>;
}

impl Headers for std::collections::HashMap<String, String> {
    fn get(&self, key: &str) -> Option<&str> {
        std::collections::HashMap::get(self, key).map(String::as_str)
    }
}

// ── Envelope v2 (added in v1.3.0) ────────────────────────────────────────

/// The signing contexts envelope v2 knows. A delivery's context is decided
/// by the receiver, never read from the request.
pub const ENVELOPE_CONTEXTS: [&str; 2] = ["webhook", "response"];

/// Event and delivery ids in envelope v2 are printable ASCII (0x20 to 0x7E),
/// so they cannot carry the newline that separates the fields.
fn v2_field_ok(s: &str) -> bool {
    s.bytes().all(|b| (0x20..=0x7e).contains(&b))
}

/// Envelope v2 signed bytes, sent with the `X-KXCO-Envelope: v2` header:
///
/// ```text
/// "kxco-v2\n" + context + "\n" + timestamp + "\n" + event + "\n" + delivery_id + "\n" + raw_body
/// ```
///
/// `context` is `"webhook"` or `"response"`; `event` and `delivery_id` are
/// the `X-KXCO-Event` and `X-KXCO-Delivery` header values, `""` when absent.
/// Returns `None` for an unknown context, or a timestamp, event or delivery
/// id that is not printable ASCII.
pub fn envelope_v2(context: &str, timestamp: &str, event: &str, delivery_id: &str, raw_body: &[u8]) -> Option<Vec<u8>> {
    if !ENVELOPE_CONTEXTS.contains(&context) || !v2_field_ok(timestamp) || !v2_field_ok(event) || !v2_field_ok(delivery_id) {
        return None;
    }
    let mut out = Vec::with_capacity(32 + timestamp.len() + event.len() + delivery_id.len() + raw_body.len());
    for part in ["kxco-v2", context, timestamp, event, delivery_id] {
        out.extend_from_slice(part.as_bytes());
        out.push(b'\n');
    }
    out.extend_from_slice(raw_body);
    Some(out)
}

/// Constant-time HMAC verify over envelope v2. Unlike v1, the header must
/// carry the `sha256=` prefix.
pub fn verify_hmac_v2(
    secret: &[u8], context: &str, timestamp: &str, event: &str, delivery_id: &str, raw_body: &[u8], sig_header: &str,
) -> bool {
    if secret.is_empty() {
        return false;
    }
    let Some(env) = envelope_v2(context, timestamp, event, delivery_id, raw_body) else { return false };
    let mut mac = HmacSha256::new_from_slice(secret).expect("HMAC keys can be any size");
    mac.update(&env);
    let expected = format!("sha256={}", hex::encode(mac.finalize().into_bytes()));
    if expected.len() != sig_header.len() {
        return false;
    }
    expected.as_bytes().ct_eq(sig_header.as_bytes()).into()
}

/// ML-DSA verify over envelope v2. As [`verify_pq`], except that the header
/// must carry the `ml-dsa-65=` or `ml-dsa-87=` prefix for either key size.
pub fn verify_pq_v2(
    public_key: &[u8], context: &str, timestamp: &str, event: &str, delivery_id: &str, raw_body: &[u8], sig_header: &str,
) -> bool {
    match envelope_v2(context, timestamp, event, delivery_id, raw_body) {
        Some(env) => verify_pq_message(public_key, &env, sig_header, false),
        None => false,
    }
}

/// A pinned kid counts only when it is the fingerprint of the key it pins.
fn pin_matches_key(kid: &str, public_key: &[u8]) -> bool {
    kid_equals(kid, &fingerprint(public_key))
}

/// Which envelopes a receiver accepts. Added in v1.3.0.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum EnvelopePolicy {
    /// v1 and v2: a delivery carrying `X-KXCO-Envelope: v2` is checked as v2,
    /// any other delivery as v1. The default, and the behaviour of
    /// [`verify_delivery`].
    #[default]
    Any,
    /// v2 only: a v1 delivery does not verify.
    V2Only,
}

/// Options for [`verify_delivery_with`]. Added in v1.3.0.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifyOptions<'a> {
    pub envelope: EnvelopePolicy,
    /// The signing context this receiver expects: `"webhook"` (default) for
    /// an inbound webhook, `"response"` for a signed API response.
    pub context: &'a str,
}

impl Default for VerifyOptions<'_> {
    fn default() -> Self {
        VerifyOptions { envelope: EnvelopePolicy::Any, context: "webhook" }
    }
}

/// The envelope a delivery was checked under.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnvelopeKind {
    V1,
    V2,
    /// `X-KXCO-Envelope` held a value this verifier does not know; nothing
    /// was checked.
    Unsupported,
    /// A v1 delivery refused under [`EnvelopePolicy::V2Only`]; nothing was
    /// checked.
    V1Refused,
}

/// Result of [`verify_delivery_with`]: the usual [`VerifyResult`] and the
/// envelope it was checked under. Accept the delivery when `result.ok()`;
/// a refused or unsupported envelope never verifies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeliveryOutcome {
    pub result:   VerifyResult,
    pub envelope: EnvelopeKind,
}

impl DeliveryOutcome {
    pub fn ok(&self) -> bool {
        self.result.ok()
    }
}

/// Full delivery verifier. Either signature alone is sufficient; verifying
/// both is defence-in-depth.
///
/// A delivery carrying `X-KXCO-Envelope: v2` is checked as envelope v2 in the
/// `"webhook"` context, any other delivery as v1. For a v2-only policy, the
/// response context or to see which envelope was used, call
/// [`verify_delivery_with`].
///
/// From v1.3.0 a pinned kid must be the fingerprint of the key it pins:
/// `kid_ok` is false when `pinned_kid` is not `fingerprint(pq_public_key)`,
/// and a `pinned_kids` entry whose kid is not its key's fingerprint never
/// matches.
///
/// # Panics
/// Panics if both [`VerifyDeliveryArgs::pinned_kids`] and
/// [`VerifyDeliveryArgs::pq_public_key`]/[`VerifyDeliveryArgs::pinned_kid`]
/// are supplied — those configurations are mutually exclusive. Treat as a
/// programmer-error precondition.
pub fn verify_delivery(args: VerifyDeliveryArgs<'_>) -> VerifyResult {
    verify_delivery_with(args, &VerifyOptions::default()).result
}

/// [`verify_delivery`] with an envelope policy and signing context. Added in
/// v1.3.0.
///
/// # Panics
/// As [`verify_delivery`]; also if `opts.context` is not one of
/// [`ENVELOPE_CONTEXTS`].
pub fn verify_delivery_with(args: VerifyDeliveryArgs<'_>, opts: &VerifyOptions<'_>) -> DeliveryOutcome {
    if args.pinned_kids.is_some() && (args.pq_public_key.is_some() || args.pinned_kid.is_some()) {
        panic!("verify_delivery: pinned_kids is mutually exclusive with pq_public_key/pinned_kid — pick one shape");
    }
    if !ENVELOPE_CONTEXTS.contains(&opts.context) {
        panic!("verify_delivery_with: context must be \"webhook\" or \"response\"");
    }

    let refused = |envelope| DeliveryOutcome {
        result: VerifyResult { hmac_ok: false, pq_ok: false, timestamp_ok: false, kid_ok: false, resolved_kid: None },
        envelope,
    };
    let is_v2 = match args.headers.get("x-kxco-envelope") {
        None => false,
        Some("v2") => true,
        Some(_) => return refused(EnvelopeKind::Unsupported),
    };
    if !is_v2 && opts.envelope == EnvelopePolicy::V2Only {
        return refused(EnvelopeKind::V1Refused);
    }

    let timestamp = args.headers.get("x-kxco-timestamp").unwrap_or("");
    let sig_hmac  = args.headers.get("x-kxco-signature").unwrap_or("");
    let sig_pq    = args.headers.get("x-kxco-pq-signature").unwrap_or("");
    let kid       = args.headers.get("x-kxco-pq-kid").unwrap_or("");
    let event     = args.headers.get("x-kxco-event").unwrap_or("");
    let delivery  = args.headers.get("x-kxco-delivery").unwrap_or("");

    let ts: i64 = timestamp.parse().unwrap_or(i64::MIN);
    let window  = if args.window_seconds == 0 { DEFAULT_REPLAY_WINDOW } else { args.window_seconds };
    let timestamp_ok = ts != i64::MIN && (args.now_unix - ts).abs() <= window;

    // Resolve which pubkey (if any) to verify against this delivery. A pin
    // counts only when its kid is the fingerprint of its key.
    let (eff_pubkey, kid_ok, resolved_kid): (Option<&[u8]>, bool, Option<String>) = if let Some(set) = args.pinned_kids {
        match set.iter().find(|(k, pk)| kid_equals(kid, k) && pin_matches_key(k, pk)) {
            Some((matched_kid, pk)) => (Some(*pk), true, Some((*matched_kid).to_string())),
            None                    => (None, false, None),
        }
    } else {
        let ok = match (args.pinned_kid, args.pq_public_key) {
            (Some(pin), Some(pk)) => kid_equals(kid, pin) && pin_matches_key(pin, pk),
            (Some(pin), None)     => kid_equals(kid, pin),
            (None, _)             => true,
        };
        (args.pq_public_key, ok, None)
    };

    let hmac_ok = match (args.hmac_secret, !sig_hmac.is_empty() && timestamp_ok) {
        (Some(secret), true) if is_v2 => verify_hmac_v2(secret, opts.context, timestamp, event, delivery, args.raw_body, sig_hmac),
        (Some(secret), true) => verify_hmac(secret, timestamp, args.raw_body, sig_hmac),
        _ => false,
    };
    let pq_ok = match (eff_pubkey, !sig_pq.is_empty() && timestamp_ok && kid_ok) {
        (Some(pk), true) if is_v2 => verify_pq_v2(pk, opts.context, timestamp, event, delivery, args.raw_body, sig_pq),
        (Some(pk), true) => verify_pq(pk, timestamp, args.raw_body, sig_pq),
        _ => false,
    };

    DeliveryOutcome {
        result: VerifyResult { hmac_ok, pq_ok, timestamp_ok, kid_ok, resolved_kid },
        envelope: if is_v2 { EnvelopeKind::V2 } else { EnvelopeKind::V1 },
    }
}
