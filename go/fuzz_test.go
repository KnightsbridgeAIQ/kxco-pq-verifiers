package kxcoverify

import (
	"bytes"
	"crypto/rand"
	"strconv"
	"testing"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
)

// FuzzVerifyDelivery feeds arbitrary headers and bodies to the verifier under a
// key and secret the fuzzer does not hold. Nothing may panic, and nothing may
// be accepted.
func FuzzVerifyDelivery(f *testing.F) {
	pk, _, err := mldsa87.GenerateKey(rand.Reader)
	if err != nil {
		f.Fatal(err)
	}
	pub, err := pk.MarshalBinary()
	if err != nil {
		f.Fatal(err)
	}
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		f.Fatal(err)
	}
	kid := Fingerprint(pub)

	f.Add("sha256=00", "ml-dsa-87=00", "", "evt", "id", []byte("{}"))
	f.Add("", "ml-dsa-65=zz", "v2", "evt\n", "", []byte(nil))
	f.Add("sha256=", "ml-dsa-87=", "v3", "", "\x00", []byte("\xff"))
	f.Fuzz(func(t *testing.T, sig, pqSig, envelope, event, delivery string, body []byte) {
		headers := map[string]string{
			"x-kxco-timestamp":    strconv.FormatInt(time.Now().Unix(), 10),
			"x-kxco-signature":    sig,
			"x-kxco-pq-signature": pqSig,
			"x-kxco-pq-kid":       kid,
			"x-kxco-event":        event,
			"x-kxco-delivery":     delivery,
		}
		if envelope != "" {
			headers["x-kxco-envelope"] = envelope
		}
		r, _ := VerifyDelivery(VerifyDeliveryArgs{
			Headers: headers, RawBody: body,
			HMACSecret: secret, PQPublicKey: pub, PinnedKid: kid,
		})
		if r.Ok() {
			t.Fatalf("accepted a delivery signed with neither key: %q", headers)
		}
	})
}

// FuzzEnvelopeV2Unambiguous checks that every accepted v2 envelope splits back
// into the fields it was built from, so two deliveries never share one.
func FuzzEnvelopeV2Unambiguous(f *testing.F) {
	f.Add("evt", "id", []byte("a\nb"))
	f.Add("", "", []byte(nil))
	f.Add("a\nb", "c", []byte("d"))
	f.Fuzz(func(t *testing.T, event, delivery string, body []byte) {
		msg, err := EnvelopeV2("webhook", "1700000000", event, delivery, body)
		if err != nil {
			return
		}
		p := bytes.SplitN(msg, []byte("\n"), 6)
		if len(p) != 6 || string(p[0]) != "kxco-v2" || string(p[1]) != "webhook" || string(p[2]) != "1700000000" ||
			string(p[3]) != event || string(p[4]) != delivery || !bytes.Equal(p[5], body) {
			t.Fatalf("envelope does not split back into its fields: %q", msg)
		}
	})
}
