package kxcoverify

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

type vectorFile struct {
	Version         string              `json:"version"`
	WebhookEnvelope []envelopeVector    `json:"webhook_envelope"`
	WebhookHmac     []hmacVector        `json:"webhook_hmac"`
	Fingerprint     []fingerprintVector `json:"fingerprint"`
	MlDsaVerify     mlDsaVerifyVectors  `json:"ml_dsa_verify"`
	EnvelopeV2      envelopeV2Vectors   `json:"webhook_envelope_v2"`
}

type mlDsaVerifyVectors struct {
	PublicKeys map[string]struct {
		Algorithm *string `json:"algorithm"`
		Bytes     int     `json:"bytes"`
		Hex       string  `json:"hex"`
	} `json:"public_keys"`
	Signatures map[string]struct {
		Bytes int    `json:"bytes"`
		Hex   string `json:"hex"`
	} `json:"signatures"`
	Cases []mlDsaVerifyCase `json:"cases"`
}

type mlDsaVerifyCase struct {
	Name           string  `json:"name"`
	PublicKey      string  `json:"public_key"`
	Signature      string  `json:"signature"`
	HeaderPrefix   string  `json:"header_prefix"`
	Timestamp      string  `json:"timestamp"`
	BodyUtf8       string  `json:"body_utf8"`
	ExpectValid    bool    `json:"expect_valid"`
	RefusedBecause *string `json:"refused_because"`
}

type envelopeVector struct {
	Name              string `json:"name"`
	Timestamp         string `json:"timestamp"`
	BodyUtf8          string `json:"body_utf8"`
	ExpectEnvelopeHex string `json:"expect_envelope_hex"`
}

type hmacVector struct {
	Name          string `json:"name"`
	SecretUtf8    string `json:"secret_utf8"`
	Timestamp     string `json:"timestamp"`
	BodyUtf8      string `json:"body_utf8"`
	ExpectHmacHex string `json:"expect_hmac_hex"`
}

type fingerprintVector struct {
	Name      string `json:"name"`
	InputHex  string `json:"input_hex,omitempty"`
	InputUtf8 string `json:"input_utf8,omitempty"`
	ExpectKid string `json:"expect_kid"`
}

func loadVectors(t *testing.T) vectorFile {
	t.Helper()
	path := filepath.Join("..", "vectors", "vectors.json")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("could not read vectors: %v", err)
	}
	var v vectorFile
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatalf("could not parse vectors: %v", err)
	}
	return v
}

func TestEnvelope(t *testing.T) {
	v := loadVectors(t)
	for _, vec := range v.WebhookEnvelope {
		got := hex.EncodeToString(Envelope(vec.Timestamp, []byte(vec.BodyUtf8)))
		if got != vec.ExpectEnvelopeHex {
			t.Errorf("[envelope:%s]\n  expected: %s\n  actual:   %s", vec.Name, vec.ExpectEnvelopeHex, got)
		}
	}
}

func TestHMAC(t *testing.T) {
	v := loadVectors(t)
	for _, vec := range v.WebhookHmac {
		got := HMACHex([]byte(vec.SecretUtf8), vec.Timestamp, []byte(vec.BodyUtf8))
		if got != vec.ExpectHmacHex {
			t.Errorf("[hmac:%s]\n  expected: %s\n  actual:   %s", vec.Name, vec.ExpectHmacHex, got)
		}
		if !VerifyHMAC([]byte(vec.SecretUtf8), vec.Timestamp, []byte(vec.BodyUtf8), "sha256="+got) {
			t.Errorf("[hmac:%s] VerifyHMAC returned false on its own output", vec.Name)
		}
	}
}

func TestFingerprintHexInput(t *testing.T) {
	v := loadVectors(t)
	for _, vec := range v.Fingerprint {
		if vec.InputHex == "" {
			continue
		}
		raw, err := hex.DecodeString(vec.InputHex)
		if err != nil {
			t.Errorf("[fingerprint:%s] bad input hex: %v", vec.Name, err)
			continue
		}
		got := Fingerprint(raw)
		if got != vec.ExpectKid {
			t.Errorf("[fingerprint:%s]\n  expected: %s\n  actual:   %s", vec.Name, vec.ExpectKid, got)
		}
	}
}

func TestFingerprintUtf8Input(t *testing.T) {
	v := loadVectors(t)
	for _, vec := range v.Fingerprint {
		if vec.InputUtf8 == "" {
			continue
		}
		got := Fingerprint([]byte(vec.InputUtf8))
		if got != vec.ExpectKid {
			t.Errorf("[fingerprint:%s]\n  expected: %s\n  actual:   %s", vec.Name, vec.ExpectKid, got)
		}
	}
}

func TestKidEquals(t *testing.T) {
	if !KidEquals("4a7c9e2f1b3d5680", "4a7c9e2f1b3d5680") {
		t.Error("identical kids should be equal")
	}
	if KidEquals("4a7c9e2f1b3d5680", "0000000000000000") {
		t.Error("different kids should not be equal")
	}
	if KidEquals("short", "longer") {
		t.Error("different-length kids should not be equal")
	}
}

func TestVerifyHMACAcceptsBareAndPrefixed(t *testing.T) {
	v := loadVectors(t)
	vec := v.WebhookHmac[0]
	bare := vec.ExpectHmacHex
	prefixed := "sha256=" + bare
	if !VerifyHMAC([]byte(vec.SecretUtf8), vec.Timestamp, []byte(vec.BodyUtf8), bare) {
		t.Error("VerifyHMAC should accept bare hex header value")
	}
	if !VerifyHMAC([]byte(vec.SecretUtf8), vec.Timestamp, []byte(vec.BodyUtf8), prefixed) {
		t.Error("VerifyHMAC should accept sha256=-prefixed header value")
	}
	tampered := strings.Replace(bare, bare[:1], "0", 1)
	if VerifyHMAC([]byte(vec.SecretUtf8), vec.Timestamp, []byte(vec.BodyUtf8), tampered) {
		t.Error("VerifyHMAC should reject tampered HMAC")
	}
}

// ── v1.1.0 — PinnedKids multi-kid rotation tests ───────────────────────────

func TestVerifyDeliveryPinnedKidsRejectsMixedWithSingular(t *testing.T) {
	zeroPubKey := make([]byte, 1952)
	_, err := VerifyDelivery(VerifyDeliveryArgs{
		Headers:     map[string]string{},
		RawBody:     []byte("{}"),
		PQPublicKey: zeroPubKey,
		PinnedKid:   "aaaaaaaaaaaaaaaa",
		PinnedKids: map[string][]byte{
			"aaaaaaaaaaaaaaaa": zeroPubKey,
		},
	})
	if err == nil || !strings.Contains(err.Error(), "mutually exclusive") {
		t.Fatalf("expected mutually-exclusive error, got %v", err)
	}
}

func TestVerifyDeliveryPinnedKidsKidMismatch(t *testing.T) {
	zeroPubKey := make([]byte, 1952)
	now := time.Now().Unix()
	r, err := VerifyDelivery(VerifyDeliveryArgs{
		Headers: map[string]string{
			"x-kxco-timestamp":    strconv.FormatInt(now, 10),
			"x-kxco-pq-kid":       "cccccccccccccccc",
			"x-kxco-pq-signature": "ml-dsa-65=" + strings.Repeat("00", 3309),
		},
		RawBody: []byte("{}"),
		PinnedKids: map[string][]byte{
			"aaaaaaaaaaaaaaaa": zeroPubKey,
			"bbbbbbbbbbbbbbbb": zeroPubKey,
		},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if r.KidOk {
		t.Error("expected KidOk=false for unmatched kid")
	}
	if r.ResolvedKid != "" {
		t.Errorf("expected empty ResolvedKid, got %q", r.ResolvedKid)
	}
	if r.PqOk {
		t.Error("expected PqOk=false when KidOk=false")
	}
	if r.Ok() {
		t.Error("expected Ok=false for unmatched kid")
	}
}

func TestVerifyDeliveryPinnedKidsKidMatchResolves(t *testing.T) {
	// Each kid is its key's fingerprint: from v1.3.0 an entry whose kid is not
	// never matches.
	keyA, keyB := make([]byte, 1952), bytes.Repeat([]byte{1}, 1952)
	kidA := Fingerprint(keyA)
	now := time.Now().Unix()
	r, err := VerifyDelivery(VerifyDeliveryArgs{
		Headers: map[string]string{
			"x-kxco-timestamp": strconv.FormatInt(now, 10),
			"x-kxco-pq-kid":    kidA,
		},
		RawBody: []byte("{}"),
		PinnedKids: map[string][]byte{
			kidA:              keyA,
			Fingerprint(keyB): keyB,
		},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !r.KidOk {
		t.Error("expected KidOk=true for matched kid")
	}
	if r.ResolvedKid != kidA {
		t.Errorf("expected ResolvedKid=%q, got %q", kidA, r.ResolvedKid)
	}
	if r.PqOk {
		t.Error("expected PqOk=false (no signature provided)")
	}
	if !r.TimestampOk {
		t.Error("expected TimestampOk=true for fresh timestamp")
	}
}

// ── ML-DSA-65 and ML-DSA-87 verification vectors ───────────────────────────

// mlDsaCaseInputs resolves a case's key and header from the shared vectors,
// checking the declared byte counts so a damaged vectors file cannot pass.
func mlDsaCaseInputs(t *testing.T, v mlDsaVerifyVectors, c mlDsaVerifyCase) ([]byte, string) {
	t.Helper()
	k, ok := v.PublicKeys[c.PublicKey]
	if !ok {
		t.Fatalf("unknown public_key %q", c.PublicKey)
	}
	s, ok := v.Signatures[c.Signature]
	if !ok {
		t.Fatalf("unknown signature %q", c.Signature)
	}
	pk, err := hex.DecodeString(k.Hex)
	if err != nil || len(pk) != k.Bytes {
		t.Fatalf("public key %q: %d bytes, want %d (err %v)", c.PublicKey, len(pk), k.Bytes, err)
	}
	sig, err := hex.DecodeString(s.Hex)
	if err != nil || len(sig) != s.Bytes {
		t.Fatalf("signature %q: %d bytes, want %d (err %v)", c.Signature, len(sig), s.Bytes, err)
	}
	return pk, c.HeaderPrefix + s.Hex
}

func TestMLDSAVerifyVectors(t *testing.T) {
	v := loadVectors(t).MlDsaVerify
	if len(v.Cases) == 0 {
		t.Fatal("no ml_dsa_verify cases in vectors.json")
	}
	// Refusals the API reports as an error rather than a plain false.
	errReasons := map[string]bool{
		"declared algorithm disagrees with the key": true,
		"public key size is neither 1952 nor 2592":  true,
		"an ML-DSA-87 key takes no bare-hex form":   true,
	}
	for _, c := range v.Cases {
		c := c
		t.Run(c.Name, func(t *testing.T) {
			pk, header := mlDsaCaseInputs(t, v, c)
			ok, err := VerifyPQ(pk, c.Timestamp, []byte(c.BodyUtf8), header)
			if c.ExpectValid {
				if err != nil || !ok {
					t.Fatalf("expected valid, got ok=%v err=%v", ok, err)
				}
				return
			}
			if ok {
				t.Fatalf("expected refusal (%v), got ok=true", *c.RefusedBecause)
			}
			if wantErr := errReasons[*c.RefusedBecause]; wantErr != (err != nil) {
				t.Fatalf("refused because %q: want error=%v, got err=%v", *c.RefusedBecause, wantErr, err)
			}
		})
	}
}

// A rotation set may hold an ML-DSA-65 and an ML-DSA-87 key side by side; each
// delivery is verified under the set of the key its kid resolves to.
func TestVerifyDeliveryPinnedKidsMixedParameterSets(t *testing.T) {
	v := loadVectors(t).MlDsaVerify
	find := func(name string) mlDsaVerifyCase {
		for _, c := range v.Cases {
			if c.Name == name {
				return c
			}
		}
		t.Fatalf("missing case %q", name)
		return mlDsaVerifyCase{}
	}
	c87 := find("ML-DSA-87 valid, ml-dsa-87= prefix")
	c65 := find("ML-DSA-65 valid, ml-dsa-65= prefix (unchanged behaviour)")
	pk87, h87 := mlDsaCaseInputs(t, v, c87)
	pk65, h65 := mlDsaCaseInputs(t, v, c65)
	kid87, kid65 := Fingerprint(pk87), Fingerprint(pk65)
	kids := map[string][]byte{kid87: pk87, kid65: pk65}
	// The vectors carry a fixed 2025 timestamp; widen the window so only the
	// signature and kid predicates are under test.
	const window = int64(1) << 40

	deliver := func(kid, header string, c mlDsaVerifyCase) (Result, error) {
		return VerifyDelivery(VerifyDeliveryArgs{
			Headers: map[string]string{
				"x-kxco-timestamp":    c.Timestamp,
				"x-kxco-pq-kid":       kid,
				"x-kxco-pq-signature": header,
			},
			RawBody:       []byte(c.BodyUtf8),
			PinnedKids:    kids,
			WindowSeconds: window,
		})
	}

	for _, tc := range []struct {
		name, kid, header string
		c                 mlDsaVerifyCase
	}{
		{"ML-DSA-87 kid", kid87, h87, c87},
		{"ML-DSA-65 kid", kid65, h65, c65},
	} {
		r, err := deliver(tc.kid, tc.header, tc.c)
		if err != nil || !r.PqOk || !r.Ok() || r.ResolvedKid != tc.kid {
			t.Errorf("%s: expected PqOk and ResolvedKid=%s, got %+v err=%v", tc.name, tc.kid, r, err)
		}
	}

	// An ML-DSA-87 signature presented under the ML-DSA-65 key's kid is refused.
	r, err := deliver(kid65, h87, c87)
	if r.PqOk || r.Ok() || err == nil {
		t.Errorf("ML-DSA-87 header under ML-DSA-65 kid: expected refusal with error, got %+v err=%v", r, err)
	}
}

// ── v1.3.0 — kid bound to key, envelope v2 ──────────────────────────────────

type envelopeV2Vectors struct {
	HmacSecretUtf8 string            `json:"hmac_secret_utf8"`
	PublicKeys     map[string]string `json:"public_keys"`
	Signed         []struct {
		Name              string `json:"name"`
		PublicKey         string `json:"public_key"`
		Context           string `json:"context"`
		Timestamp         string `json:"timestamp"`
		Event             string `json:"event"`
		DeliveryID        string `json:"delivery_id"`
		BodyUtf8          string `json:"body_utf8"`
		ExpectEnvelopeHex string `json:"expect_envelope_hex"`
		HmacHeader        string `json:"hmac_header"`
		PqHeader          string `json:"pq_header"`
		V1HmacHeader      string `json:"v1_hmac_header"`
		V1PqHeader        string `json:"v1_pq_header"`
	} `json:"signed"`
	Cases []struct {
		Name         string `json:"name"`
		Signed       string `json:"signed"`
		Context      string `json:"context"`
		Event        string `json:"event"`
		DeliveryID   string `json:"delivery_id"`
		BodyUtf8     string `json:"body_utf8"`
		HeaderFrom   string `json:"header_from"`
		ExpectHmacOk bool   `json:"expect_hmac_ok"`
		ExpectPqOk   bool   `json:"expect_pq_ok"`
	} `json:"cases"`
	KidBinding []struct {
		Name        string `json:"name"`
		PublicKey   string `json:"public_key"`
		PinnedKid   string `json:"pinned_kid"`
		HeaderKid   string `json:"header_kid"`
		ExpectKidOk bool   `json:"expect_kid_ok"`
	} `json:"kid_binding"`
}

func TestKidBindingVectors(t *testing.T) {
	v := loadVectors(t).EnvelopeV2
	if len(v.KidBinding) == 0 {
		t.Fatal("no kid_binding vectors")
	}
	for _, k := range v.KidBinding {
		pk, _ := hex.DecodeString(v.PublicKeys[k.PublicKey])
		headers := map[string]string{"x-kxco-timestamp": "1748000000", "x-kxco-pq-kid": k.HeaderKid}
		r, err := VerifyDelivery(VerifyDeliveryArgs{Headers: headers, RawBody: nil, PQPublicKey: pk, PinnedKid: k.PinnedKid})
		if err != nil || r.KidOk != k.ExpectKidOk {
			t.Errorf("[kid_binding:%s] single: KidOk=%v err=%v, want %v", k.Name, r.KidOk, err, k.ExpectKidOk)
		}
		r, err = VerifyDelivery(VerifyDeliveryArgs{Headers: headers, RawBody: nil, PinnedKids: map[string][]byte{k.PinnedKid: pk}})
		if err != nil || r.KidOk != k.ExpectKidOk {
			t.Errorf("[kid_binding:%s] PinnedKids: KidOk=%v err=%v, want %v", k.Name, r.KidOk, err, k.ExpectKidOk)
		}
	}
}

func TestEnvelopeV2Vectors(t *testing.T) {
	v := loadVectors(t).EnvelopeV2
	if len(v.Cases) == 0 {
		t.Fatal("no webhook_envelope_v2 cases")
	}
	secret := []byte(v.HmacSecretUtf8)
	for _, s := range v.Signed {
		env, err := EnvelopeV2(s.Context, s.Timestamp, s.Event, s.DeliveryID, []byte(s.BodyUtf8))
		if err != nil || hex.EncodeToString(env) != s.ExpectEnvelopeHex {
			t.Errorf("[envelope_v2:%s] envelope mismatch (err=%v)", s.Name, err)
		}
	}
	for _, c := range v.Cases {
		var found bool
		for _, s := range v.Signed {
			if s.Name != c.Signed {
				continue
			}
			found = true
			hmacHdr, pqHdr := s.HmacHeader, s.PqHeader
			if c.HeaderFrom == "v1" {
				hmacHdr, pqHdr = s.V1HmacHeader, s.V1PqHeader
			}
			pk, _ := hex.DecodeString(v.PublicKeys[s.PublicKey])
			if got := VerifyHMACV2(secret, c.Context, s.Timestamp, c.Event, c.DeliveryID, []byte(c.BodyUtf8), hmacHdr); got != c.ExpectHmacOk {
				t.Errorf("[envelope_v2:%s] hmac got %v, want %v", c.Name, got, c.ExpectHmacOk)
			}
			got, err := VerifyPQV2(pk, c.Context, s.Timestamp, c.Event, c.DeliveryID, []byte(c.BodyUtf8), pqHdr)
			// A refused header form is an error in Go, as for VerifyPQ; it is never a pass.
			if (err == nil && got != c.ExpectPqOk) || (err != nil && c.ExpectPqOk) {
				t.Errorf("[envelope_v2:%s] pq got %v (err=%v), want %v", c.Name, got, err, c.ExpectPqOk)
			}
		}
		if !found {
			t.Errorf("[envelope_v2:%s] signed entry %q missing", c.Name, c.Signed)
		}
	}
}

func TestEnvelopeV2Delivery(t *testing.T) {
	secret := []byte("shared-secret-bytes")
	body := []byte(`{"amount":100}`)
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	v2 := func(context string) map[string]string {
		msg, err := EnvelopeV2(context, ts, "invoice.paid", "dlv_1", body)
		if err != nil {
			t.Fatal(err)
		}
		m := hmac.New(sha256.New, secret)
		m.Write(msg)
		return map[string]string{
			"x-kxco-envelope": "v2", "x-kxco-timestamp": ts, "x-kxco-event": "invoice.paid",
			"x-kxco-delivery": "dlv_1", "x-kxco-signature": "sha256=" + hex.EncodeToString(m.Sum(nil)),
		}
	}
	with := func(h map[string]string, k, val string) map[string]string {
		out := map[string]string{}
		for a, b := range h {
			out[a] = b
		}
		if val == "" {
			delete(out, k)
		} else {
			out[k] = val
		}
		return out
	}
	check := func(h map[string]string, envelope, context string) (Result, error) {
		return VerifyDelivery(VerifyDeliveryArgs{Headers: h, RawBody: body, HMACSecret: secret, Envelope: envelope, Context: context})
	}

	if r, err := check(v2("webhook"), "", ""); err != nil || !r.Ok() || r.Envelope != "v2" {
		t.Errorf("valid v2: %+v %v", r, err)
	}
	for _, tc := range []struct{ k, v string }{
		{"x-kxco-event", "invoice.refunded"}, {"x-kxco-delivery", "dlv_999"}, {"x-kxco-envelope", ""}, {"x-kxco-event", ""},
	} {
		if r, _ := check(with(v2("webhook"), tc.k, tc.v), "", ""); r.Ok() {
			t.Errorf("tampered %s=%q verified", tc.k, tc.v)
		}
	}
	if r, err := check(with(v2("webhook"), "x-kxco-envelope", "v3"), "", ""); err == nil || r.Ok() || r.Envelope != "unsupported" {
		t.Errorf("unknown envelope: %+v %v", r, err)
	}
	if r, _ := check(v2("response"), "", ""); r.Ok() {
		t.Error("a response verified as a webhook")
	}
	if r, err := check(v2("response"), "", "response"); err != nil || !r.Ok() {
		t.Errorf("response context: %+v %v", r, err)
	}
	v1 := map[string]string{"x-kxco-timestamp": ts, "x-kxco-signature": "sha256=" + HMACHex(secret, ts, body)}
	if r, err := check(v1, "", ""); err != nil || !r.Ok() || r.Envelope != "v1" {
		t.Errorf("v1 default: %+v %v", r, err)
	}
	if r, err := check(v1, "v2", ""); err != nil || r.Ok() || r.Envelope != "v1" {
		t.Errorf("v1 under Envelope v2: %+v %v", r, err)
	}
	if r, _ := check(with(v1, "x-kxco-envelope", "v2"), "", ""); r.Ok() {
		t.Error("v1 signature relabelled v2 verified")
	}
	if _, err := check(v1, "v1", ""); err == nil {
		t.Error("Envelope \"v1\" should be refused")
	}
	if _, err := EnvelopeV2("webhook", ts, "a\nb", "", body); err == nil {
		t.Error("a newline in the event should be refused")
	}
}

func TestNonASCIIHeadersAreFalse(t *testing.T) {
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	pk := make([]byte, 1952)
	for _, h := range []map[string]string{
		{"x-kxco-timestamp": ts, "x-kxco-signature": "sha256=" + strings.Repeat("é", 64)},
		{"x-kxco-timestamp": ts, "x-kxco-pq-kid": strings.Repeat("é", 16)},
		{"x-kxco-timestamp": ts, "x-kxco-envelope": "v2", "x-kxco-event": "é", "x-kxco-signature": "sha256=" + strings.Repeat("0", 64)},
	} {
		r, _ := VerifyDelivery(VerifyDeliveryArgs{Headers: h, RawBody: []byte("{}"), HMACSecret: []byte("s"), PQPublicKey: pk, PinnedKid: Fingerprint(pk)})
		if r.Ok() || r.HmacOk {
			t.Errorf("non-ASCII header verified: %v", h)
		}
	}
}

// An unset environment variable gives []byte(""), which is not nil. Anyone can
// compute an HMAC under it, so it must never verify, in either envelope.
func TestEmptyHMACSecretNeverVerifies(t *testing.T) {
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	body := []byte(`{"amount":1}`)
	v2, err := EnvelopeV2("webhook", ts, "", "", body)
	if err != nil {
		t.Fatal(err)
	}
	mac := hmac.New(sha256.New, nil)
	mac.Write(v2)
	for name, headers := range map[string]map[string]string{
		"v1": {"x-kxco-timestamp": ts, "x-kxco-signature": "sha256=" + HMACHex(nil, ts, body)},
		"v2": {"x-kxco-timestamp": ts, "x-kxco-envelope": "v2", "x-kxco-signature": "sha256=" + hex.EncodeToString(mac.Sum(nil))},
	} {
		r, err := VerifyDelivery(VerifyDeliveryArgs{Headers: headers, RawBody: body, HMACSecret: []byte("")})
		if err != nil {
			t.Fatal(err)
		}
		if r.HmacOk || r.Ok() {
			t.Errorf("%s: a forged delivery verified under an empty secret", name)
		}
	}
}
