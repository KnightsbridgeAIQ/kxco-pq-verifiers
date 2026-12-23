// Runs the shared vectors through kxco-post-quantum, the library they were
// generated from, so this job fails if a core release stops matching the
// Go, Python and Rust verifiers. The dependency is locked in package-lock.json
// and Dependabot proposes each new core release as a pull request.
import { readFileSync } from 'node:fs'
import assert from 'node:assert/strict'
import { fingerprint, mlDsa, webhook } from 'kxco-post-quantum'

const v = JSON.parse(readFileSync(new URL('../vectors/vectors.json', import.meta.url), 'utf8'))
const enc = new TextEncoder()
const hex = (b) => Buffer.from(b).toString('hex')
let checked = 0

for (const c of v.fingerprint) {
  let input
  if (c.input_hex !== undefined) input = c.input_hex
  else if (c.input_utf8 !== undefined) input = enc.encode(c.input_utf8)
  else if (c.input_source === 'mlDsa.keypairFromMaster(0x00*32, "platform-v1").publicKey') {
    input = mlDsa.keypairFromMaster(new Uint8Array(32), 'platform-v1').publicKey
  } else throw new Error(`fingerprint: ${c.name}: no input this check knows how to build`)
  assert.equal(fingerprint(input), c.expect_kid, `fingerprint: ${c.name}`)
  checked++
}
for (const c of v.webhook_envelope) {
  assert.equal(hex(webhook.envelope(c.timestamp, enc.encode(c.body_utf8))), c.expect_envelope_hex, `envelope: ${c.name}`)
  checked++
}
for (const c of v.webhook_hmac) {
  assert.equal(webhook.hmacHex(enc.encode(c.secret_utf8), c.timestamp, enc.encode(c.body_utf8)), c.expect_hmac_hex, `hmac: ${c.name}`)
  checked++
}
for (const s of v.webhook_envelope_v2.signed) {
  const got = webhook.envelopeV2(s.context, s.timestamp, s.event, s.delivery_id, enc.encode(s.body_utf8))
  assert.equal(hex(got), s.expect_envelope_hex, `envelope v2: ${s.name}`)
  checked++
}
const m = v.ml_dsa_verify
for (const c of m.cases) {
  const pk = Buffer.from(m.public_keys[c.public_key].hex, 'hex')
  const header = c.header_prefix + m.signatures[c.signature].hex
  const got = webhook.verifyPq(pk, c.timestamp, enc.encode(c.body_utf8), header)
  assert.equal(got, c.expect_valid, `ml_dsa_verify: ${c.name}`)
  checked++
}
console.log(`kxco-post-quantum matches all ${checked} shared vectors.`)
