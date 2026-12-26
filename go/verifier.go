// Package kxcoverify is a receiver-side verifier for the KXCO hybrid HMAC and
// ML-DSA webhook signature scheme, ML-DSA-87 and ML-DSA-65 (FIPS 204). The
// receiver's pinned public key decides which parameter set a signature is
// verified under.
//
// Wire format is documented in the parent repository's README. The same wire
// format is implemented in kxco-post-quantum (npm), the Python verifier, and
// the Rust verifier — signatures are interchangeable across all four.
package kxcoverify

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
)

// DefaultReplayWindow is the time window (seconds) within which a delivery
// timestamp must fall, relative to local clock, for the timestamp check to pass.
const DefaultReplayWindow = 300

// Result captures which of the verification predicates passed for a delivery.
// A delivery is acceptable if (HmacOk || PqOk) && TimestampOk && KidOk.
type Result struct {
	HmacOk      bool
	PqOk        bool
	TimestampOk bool
	KidOk       bool
	// ResolvedKid is populated when PinnedKids is used and the incoming
	// X-KXCO-PQ-Kid header matched one of the pinned entries. Empty for
	// single-kid mode.
	ResolvedKid string
	// Envelope is "v1" or "v2", the envelope the delivery used, or
	// "unsupported" when X-KXCO-Envelope named anything else. Added in v1.3.0.
	Envelope string
}

// Ok reports whether the delivery should be accepted.
func (r Result) Ok() bool {
	return (r.HmacOk || r.PqOk) && r.TimestampOk && r.KidOk
}

// Envelope returns the canonical signed envelope: timestamp + "." + body.
//
// This is the exact byte sequence the sender signs. Receivers MUST construct
// the envelope from the timestamp header and the raw body bytes as received —
// re-serialising a parsed JSON object will not produce the same bytes.
func Envelope(timestamp string, rawBody []byte) []byte {
	out := make([]byte, 0, len(timestamp)+1+len(rawBody))
	out = append(out, timestamp...)
	out = append(out, '.')
	out = append(out, rawBody...)
	return out
}

// HMACHex computes the HMAC-SHA-256 over the envelope and returns the hex.
// No "sha256=" prefix.
func HMACHex(secret []byte, timestamp string, rawBody []byte) string {
	m := hmac.New(sha256.New, secret)
	m.Write(Envelope(timestamp, rawBody))
	return hex.EncodeToString(m.Sum(nil))
}

// VerifyHMAC checks the X-KXCO-Signature header against the envelope.
// Accepts the value with or without the "sha256=" prefix.
// An empty secret never verifies: anyone can compute an HMAC under it.
func VerifyHMAC(secret []byte, timestamp string, rawBody []byte, sigHeader string) bool {
	if len(secret) == 0 {
		return false
	}
	expected := "sha256=" + HMACHex(secret, timestamp, rawBody)
	given := sigHeader
	if !strings.HasPrefix(given, "sha256=") {
		given = "sha256=" + given
	}
	return subtle.ConstantTimeCompare([]byte(expected), []byte(given)) == 1
}

// mlDsaSet is one ML-DSA parameter set the verifier accepts.
type mlDsaSet struct {
	name    string // header prefix without the "=", e.g. "ml-dsa-65"
	label   string // e.g. "ML-DSA-65"
	sigSize int
	verify  func(publicKey, msg, sig []byte) (bool, error)
}

var (
	mlDsa65Set = mlDsaSet{name: "ml-dsa-65", label: "ML-DSA-65", sigSize: mldsa65.SignatureSize,
		verify: func(publicKey, msg, sig []byte) (bool, error) {
			var pk mldsa65.PublicKey
			if err := pk.UnmarshalBinary(publicKey); err != nil {
				return false, fmt.Errorf("invalid ML-DSA-65 public key: %w", err)
			}
			return mldsa65.Verify(&pk, msg, nil, sig), nil
		}}
	mlDsa87Set = mlDsaSet{name: "ml-dsa-87", label: "ML-DSA-87", sigSize: mldsa87.SignatureSize,
		verify: func(publicKey, msg, sig []byte) (bool, error) {
			var pk mldsa87.PublicKey
			if err := pk.UnmarshalBinary(publicKey); err != nil {
				return false, fmt.Errorf("invalid ML-DSA-87 public key: %w", err)
			}
			return mldsa87.Verify(&pk, msg, nil, sig), nil
		}}
)

// mlDsaSetForPublicKey picks the parameter set from the public key size:
// 1952 bytes is ML-DSA-65, 2592 bytes is ML-DSA-87, anything else is refused.
func mlDsaSetForPublicKey(publicKey []byte) (mlDsaSet, error) {
	switch len(publicKey) {
	case mldsa65.PublicKeySize:
		return mlDsa65Set, nil
	case mldsa87.PublicKeySize:
		return mlDsa87Set, nil
	}
	return mlDsaSet{}, fmt.Errorf("invalid ML-DSA public key: %d bytes, want %d (ML-DSA-65) or %d (ML-DSA-87)",
		len(publicKey), mldsa65.PublicKeySize, mldsa87.PublicKeySize)
}

// VerifyPQ verifies the X-KXCO-PQ-Signature ML-DSA signature.
//
// publicKey is the raw ML-DSA public key (decoded from the hex value of
// /.well-known/kxco-pq-pubkey) and it decides the parameter set: 1952 bytes
// is ML-DSA-65 and 2592 bytes is ML-DSA-87. Any other size is an error.
//
// The header value carries an "ml-dsa-87=" or "ml-dsa-65=" prefix naming the
// key's set. A prefix naming the other parameter set from the key's is an
// error. An ML-DSA-65 key also takes the bare hex, as it always has; an
// ML-DSA-87 key takes only "ml-dsa-87=", and bare hex under it is an error,
// as in kxco-post-quantum 1.8.0 and later. A signature that is not the size of
// the key's set (3309 bytes for ML-DSA-65, 4627 for ML-DSA-87) does not verify.
func VerifyPQ(publicKey []byte, timestamp string, rawBody []byte, sigHeader string) (bool, error) {
	return verifyPQMessage(publicKey, Envelope(timestamp, rawBody), sigHeader, true)
}

// verifyPQMessage is the ML-DSA check behind VerifyPQ and VerifyPQV2, over msg.
// allowBare lets an ML-DSA-65 key take a bare hex header, as v1 always has.
func verifyPQMessage(publicKey, msg []byte, sigHeader string, allowBare bool) (bool, error) {
	set, err := mlDsaSetForPublicKey(publicKey)
	if err != nil {
		return false, err
	}

	hexSig, prefixed := sigHeader, false
	for _, declared := range []mlDsaSet{mlDsa65Set, mlDsa87Set} {
		if rest, found := strings.CutPrefix(sigHeader, declared.name+"="); found {
			if declared.name != set.name {
				return false, fmt.Errorf("signature header declares %s but the public key is %s", declared.label, set.label)
			}
			hexSig, prefixed = rest, true
			break
		}
	}
	if !prefixed && (set.name == mlDsa87Set.name || !allowBare) {
		return false, fmt.Errorf("an %s signature header must carry the %s= prefix", set.label, set.name)
	}

	sigBytes, err := hex.DecodeString(hexSig)
	if err != nil {
		return false, fmt.Errorf("%s signature is not hex: %w", set.name, err)
	}
	if len(sigBytes) != set.sigSize {
		return false, nil
	}

	return set.verify(publicKey, msg, sigBytes)
}

// Fingerprint returns the 16-hex kid of a public key: first 8 bytes of SHA-256.
func Fingerprint(publicKey []byte) string {
	sum := sha256.Sum256(publicKey)
	return hex.EncodeToString(sum[:8])
}

// KidEquals is a constant-time string compare suitable for header kids.
func KidEquals(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// VerifyDeliveryArgs bundles the inputs to a full verification.
type VerifyDeliveryArgs struct {
	Headers     map[string]string // lowercase header keys
	RawBody     []byte
	HMACSecret  []byte // optional: omit to skip HMAC check; an empty secret never verifies
	PQPublicKey []byte // optional: omit to skip PQ check
	PinnedKid   string // required when PQPublicKey is set
	// PinnedKids is a map of kid hex → raw ML-DSA pubkey (1952 bytes for
	// ML-DSA-65, 2592 bytes for ML-DSA-87; the two may be mixed).
	// When set, the verifier looks up the incoming X-KXCO-PQ-Kid header
	// against the map and uses the matched pubkey. Mutually exclusive
	// with PQPublicKey / PinnedKid (combining them returns an error).
	//
	// Added in v1.1.0 for Phase 5 multi-kid rotation support — see the
	// rotation playbook in kxco-post-quantum-webhook.
	PinnedKids    map[string][]byte
	WindowSeconds int64 // default DefaultReplayWindow
	// Envelope is "" or "any" (default: v1 and v2 deliveries are both
	// accepted) or "v2" (a delivery without X-KXCO-Envelope: v2 is refused).
	// Added in v1.3.0.
	Envelope string
	// Context is the context a v2 delivery must have been signed under:
	// "webhook" (the default when empty) or "response". Added in v1.3.0.
	Context string
}

// ── Envelope v2 ─────────────────────────────────────────────────────────────
//
// A delivery carrying "X-KXCO-Envelope: v2" is signed over the UTF-8 bytes
//
//	"kxco-v2" \n context \n timestamp \n event \n deliveryId \n rawBody
//
// where context is "webhook" or "response" and event / deliveryId are the
// X-KXCO-Event / X-KXCO-Delivery values ("" when absent), printable ASCII
// only. The HMAC must carry "sha256=" and the PQ signature its set's prefix.
// A delivery without the header is v1 (timestamp + "." + body), unchanged.
// Shared with kxco-post-quantum 1.16.0 and kxco-post-quantum-webhook 1.5.0;
// vectors in vectors.json, section webhook_envelope_v2.

func v2FieldOk(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

// EnvelopeV2 returns the v2 signed envelope. It is an error for context to be
// other than "webhook" or "response", or for event or deliveryID to hold a
// byte outside printable ASCII.
func EnvelopeV2(context, timestamp, event, deliveryID string, rawBody []byte) ([]byte, error) {
	if context != "webhook" && context != "response" {
		return nil, fmt.Errorf("envelope v2: context must be \"webhook\" or \"response\", got %q", context)
	}
	if !v2FieldOk(event) || !v2FieldOk(deliveryID) {
		return nil, errors.New("envelope v2: event and delivery id must be printable ASCII (0x20 to 0x7E)")
	}
	head := "kxco-v2\n" + context + "\n" + timestamp + "\n" + event + "\n" + deliveryID + "\n"
	out := make([]byte, 0, len(head)+len(rawBody))
	out = append(out, head...)
	return append(out, rawBody...), nil
}

// VerifyHMACV2 checks a v2 X-KXCO-Signature ("sha256=" required) in constant
// time. Malformed input is false.
func VerifyHMACV2(secret []byte, context, timestamp, event, deliveryID string, rawBody []byte, sigHeader string) bool {
	if len(secret) == 0 {
		return false
	}
	if !strings.HasPrefix(sigHeader, "sha256=") {
		return false
	}
	msg, err := EnvelopeV2(context, timestamp, event, deliveryID, rawBody)
	if err != nil {
		return false
	}
	m := hmac.New(sha256.New, secret)
	m.Write(msg)
	expected := "sha256=" + hex.EncodeToString(m.Sum(nil))
	return subtle.ConstantTimeCompare([]byte(expected), []byte(sigHeader)) == 1
}

// VerifyPQV2 verifies a v2 X-KXCO-PQ-Signature. The prefix naming the key's
// set is required. Errors are as for VerifyPQ, plus an invalid envelope.
func VerifyPQV2(publicKey []byte, context, timestamp, event, deliveryID string, rawBody []byte, sigHeader string) (bool, error) {
	msg, err := EnvelopeV2(context, timestamp, event, deliveryID, rawBody)
	if err != nil {
		return false, err
	}
	return verifyPQMessage(publicKey, msg, sigHeader, false)
}

// pinMatchesKey reports whether kid is the fingerprint of publicKey.
func pinMatchesKey(kid string, publicKey []byte) bool {
	return KidEquals(kid, Fingerprint(publicKey))
}

// VerifyDelivery checks every available signature and the timestamp window.
// Either signature alone is sufficient; verifying both is defence-in-depth.
//
// From v1.3.0 a pinned kid counts only when it is the fingerprint of the key
// it is pinned to: PinnedKid must be Fingerprint(PQPublicKey), and a PinnedKids
// entry whose kid is not its key's fingerprint never matches. A delivery with
// X-KXCO-Envelope: v2 is verified over the v2 envelope under args.Context;
// args.Envelope == "v2" refuses v1 deliveries; any other X-KXCO-Envelope value
// is refused with an error.
func VerifyDelivery(args VerifyDeliveryArgs) (Result, error) {
	if args.PinnedKids != nil && (args.PinnedKid != "" || args.PQPublicKey != nil) {
		return Result{}, errors.New("VerifyDelivery: PinnedKids is mutually exclusive with PinnedKid/PQPublicKey — pick one shape")
	}
	if args.Envelope != "" && args.Envelope != "any" && args.Envelope != "v2" {
		return Result{}, fmt.Errorf("VerifyDelivery: Envelope must be \"any\" or \"v2\", got %q", args.Envelope)
	}
	context := args.Context
	if context == "" {
		context = "webhook"
	}
	if context != "webhook" && context != "response" {
		return Result{}, fmt.Errorf("VerifyDelivery: Context must be \"webhook\" or \"response\", got %q", args.Context)
	}

	envHeader, hasEnv := args.Headers["x-kxco-envelope"]
	if hasEnv && envHeader != "v2" {
		return Result{Envelope: "unsupported"}, fmt.Errorf("unsupported x-kxco-envelope %q", envHeader)
	}
	isV2 := hasEnv
	if !isV2 && args.Envelope == "v2" {
		return Result{Envelope: "v1"}, nil
	}
	envName := "v1"
	if isV2 {
		envName = "v2"
	}

	if args.WindowSeconds == 0 {
		args.WindowSeconds = DefaultReplayWindow
	}
	timestamp := args.Headers["x-kxco-timestamp"]
	sigHmac := args.Headers["x-kxco-signature"]
	sigPq := args.Headers["x-kxco-pq-signature"]
	kid := args.Headers["x-kxco-pq-kid"]

	ts, err := strconv.ParseInt(timestamp, 10, 64)
	if err != nil {
		return Result{Envelope: envName}, errors.New("missing or invalid x-kxco-timestamp")
	}
	delta := time.Now().Unix() - ts
	if delta < 0 {
		delta = -delta
	}

	// Resolve which pubkey to verify against this delivery.
	var (
		effPubKey = args.PQPublicKey
		resolved  string
		kidOk     bool
	)
	if args.PinnedKids != nil {
		if k, found := args.PinnedKids[kid]; found && pinMatchesKey(kid, k) {
			effPubKey = k
			resolved = kid
			kidOk = true
		} else {
			effPubKey = nil
			kidOk = false // no match in the pin set
		}
	} else {
		kidOk = args.PinnedKid == "" ||
			(KidEquals(kid, args.PinnedKid) && (args.PQPublicKey == nil || pinMatchesKey(args.PinnedKid, args.PQPublicKey)))
	}

	r := Result{
		TimestampOk: delta <= args.WindowSeconds,
		KidOk:       kidOk,
		ResolvedKid: resolved,
		Envelope:    envName,
	}

	event := args.Headers["x-kxco-event"]
	deliveryID := args.Headers["x-kxco-delivery"]
	if args.HMACSecret != nil && sigHmac != "" && r.TimestampOk {
		if isV2 {
			r.HmacOk = VerifyHMACV2(args.HMACSecret, context, timestamp, event, deliveryID, args.RawBody, sigHmac)
		} else {
			r.HmacOk = VerifyHMAC(args.HMACSecret, timestamp, args.RawBody, sigHmac)
		}
	}
	if effPubKey != nil && sigPq != "" && r.TimestampOk && r.KidOk {
		var ok bool
		if isV2 {
			ok, err = VerifyPQV2(effPubKey, context, timestamp, event, deliveryID, args.RawBody, sigPq)
		} else {
			ok, err = VerifyPQ(effPubKey, timestamp, args.RawBody, sigPq)
		}
		if err != nil {
			return r, err
		}
		r.PqOk = ok
	}
	return r, nil
}
