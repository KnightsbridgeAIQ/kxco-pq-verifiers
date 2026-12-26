# kxco-verify (Go)

Receiver-side verifier for the KXCO hybrid HMAC and ML-DSA webhook signature scheme, ML-DSA-87 and ML-DSA-65 (FIPS 204). Wire-format compatible with `kxco-post-quantum` (npm), the Python verifier, and the Rust verifier.

## Install

```bash
go get go.kxco.ai/verifiers
```

## Quick start

```go
import (
    "encoding/hex"
    "io"
    "log"
    "net/http"
    "os"
    "strings"

    kxcoverify "go.kxco.ai/verifiers"
)

// Pin these from /.well-known/kxco-pq-pubkey on first integration
// Current KXCO production kid (ML-DSA-87). Fetch fresh from /.well-known if KXCO ever rotates.
var PinnedKid    = "1fd9ed3b769c28fc"
var PinnedPubkey, _ = hex.DecodeString("...5184 hex chars...")

var hmacSecret = []byte(os.Getenv("KXCO_WEBHOOK_SECRET"))

func init() {
    if len(hmacSecret) == 0 {
        log.Fatal("KXCO_WEBHOOK_SECRET is not set")
    }
}

func handleWebhook(w http.ResponseWriter, r *http.Request) {
    body, _ := io.ReadAll(r.Body)

    // Lowercase the headers
    headers := make(map[string]string)
    for k, v := range r.Header {
        headers[strings.ToLower(k)] = v[0]
    }

    result, err := kxcoverify.VerifyDelivery(kxcoverify.VerifyDeliveryArgs{
        Headers:     headers,
        RawBody:     body,
        HMACSecret:  hmacSecret, // an empty secret never verifies
        PQPublicKey: PinnedPubkey,
        PinnedKid:   PinnedKid,
    })
    if err != nil || !result.Ok() {
        w.WriteHeader(http.StatusUnauthorized)
        return
    }
    // Process the webhook
}
```

## Running tests

The HMAC, envelope, and fingerprint test vectors use only Go's standard library and run immediately:

```bash
cd go
go test ./...
```

The ML-DSA verification depends on Cloudflare's `circl/sign/mldsa/mldsa87` and `circl/sign/mldsa/mldsa65`. `go mod tidy` will pull them on first run. The pinned public key decides the parameter set: 2592 bytes is ML-DSA-87 and 1952 bytes is ML-DSA-65.

## Wire format

| Header | Value |
|---|---|
| `X-KXCO-Timestamp`   | Unix seconds (string) |
| `X-KXCO-Signature`    | `sha256=<HMAC-SHA-256 hex>` |
| `X-KXCO-PQ-Signature` | `ml-dsa-87=<ML-DSA-87 hex, 9254 chars>` or `ml-dsa-65=<ML-DSA-65 hex, 6618 chars>`; the prefix must match the pinned key's set |
| `X-KXCO-PQ-Kid`       | 16-hex SHA-256 prefix of the platform public key |

Signed envelope: `timestamp + "." + raw_body`

`X-KXCO-Envelope: v2` selects envelope v2, which also signs the event, delivery id and context: `"kxco-v2\n" + context + "\n" + timestamp + "\n" + event + "\n" + deliveryId + "\n" + rawBody`. `VerifyDelivery` checks such a delivery as v2 (`Context` defaults to `"webhook"`); set `Envelope: "v2"` to refuse v1 deliveries once your sender uses v2. `EnvelopeV2`, `VerifyHMACV2` and `VerifyPQV2` expose the pieces. A pinned kid must be `Fingerprint(key)` of the key it pins, from v1.3.0. See the root README for details.

## License

MIT.
