/**
 * test/receipt-version-v1-7-hybrid.test.ts (Wave 3 fix pass 5, F5-03)
 *
 * hosted-v1.7 signs `alg: ed25519+ml-dsa-65` and `key_id`. The offline verifier must enforce both:
 *   - verifyReceiptSignature (Ed25519 only) REFUSES a hosted-v1.7 receipt, with a reason that names ML-DSA-65.
 *   - verifyReceiptSignatureHybrid needs BOTH signatures, and a given expected key id must equal the signed key_id.
 *   - fetchAndVerify refuses a hosted-v1.7 receipt whose signed key_id differs from /verify/pubkey key_id.
 * Older versions are unchanged: verifyReceiptSignature still verifies hosted-v1.2 on Ed25519 alone.
 */

import * as http from 'node:http'
import { createHash, generateKeyPairSync, sign } from 'node:crypto'
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js'
import { verifyReceiptSignature, verifyReceiptSignatureHybrid } from '../src/verify'
import { fetchAndVerify } from '../src/fetch'

let passed = 0
let failed = 0
function ok(label: string, cond: boolean, detail?: unknown): void {
  if (cond) { passed++; process.stdout.write(`OK   ${label}\n`) }
  else {
    failed++
    const d = detail === undefined ? '' : ' -- ' + (typeof detail === 'string' ? detail : JSON.stringify(detail))
    process.stdout.write(`FAIL ${label}${d}\n`)
  }
}

// Independent mirror of the signed bytes (sorted keys, no whitespace), as in receipt-version-v1-7.test.ts.
const V1_7_FIELDS = [
  'action_class', 'action_payload_hash', 'agent_id', 'alg', 'approver_oid', 'approver_ref',
  'attribution_envelope_hash', 'cited_oracle_inputs', 'decision', 'decision_subject_oid', 'degraded',
  'degraded_reason', 'gateway_manifest_sha256', 'goal_id', 'grant_oid', 'integrity_grade', 'intent_oid',
  'key_id', 'oid_hex', 'owner_oid', 'policy_versions', 'prev', 'receipt_id', 'recorded_at', 'replayed_after',
  'risk_level', 'rule_id', 'schema_version', 'sequence', 'session_id', 'state_sha256', 'status', 'subject_oid',
  'target_class', 'target_id', 'tenant_id',
]
function canonicalOver(p: Record<string, unknown>): string {
  const obj: Record<string, unknown> = {}
  for (const k of [...V1_7_FIELDS].sort()) if (p[k] !== undefined && p[k] !== null) obj[k] = p[k]
  return JSON.stringify(obj)
}

const { privateKey, publicKey } = generateKeyPairSync('ed25519')
const pubPem = publicKey.export({ type: 'spki', format: 'pem' }) as string
const ml = ml_dsa65.keygen(new Uint8Array(createHash('sha256').update('v1-7-hybrid-test').digest()))
const otherMl = ml_dsa65.keygen(new Uint8Array(createHash('sha256').update('v1-7-hybrid-other').digest()))
const mlPubB64 = Buffer.from(ml.publicKey).toString('base64')

const KEY_ID = 'k-test-v17-01'
const v17: Record<string, unknown> = {
  receipt_id: 'dr-w3-17h', tenant_id: 'tenant-w3', decision: 'allow', action_class: 'B', risk_level: 'medium',
  oid_hex: 'cd'.repeat(32), recorded_at: 1798675200000, sequence: 7, policy_versions: '[]',
  schema_version: 'hosted-v1.7', degraded: false, integrity_grade: 'A', alg: 'ed25519+ml-dsa-65', key_id: KEY_ID,
}
const canonical = canonicalOver(v17)
const edSig = sign(null, Buffer.from(canonical, 'utf8'), privateKey).toString('hex')
const mlSigB64 = (msg: string, sk: Uint8Array): string =>
  Buffer.from(ml_dsa65.sign(new Uint8Array(Buffer.from(msg, 'utf8')), sk)).toString('base64')
const mlSig = mlSigB64(canonical, ml.secretKey)

async function main(): Promise<void> {
  // ── 1. Ed25519 alone is not enough for hosted-v1.7 ────────────────────────
  const edOnly = verifyReceiptSignature(v17, edSig, pubPem)
  ok('Ed25519-only verify refuses a hosted-v1.7 receipt even with a good signature', !edOnly.valid, edOnly)
  ok('the refusal reason names ML-DSA-65', /ML-DSA-65/.test(edOnly.reason ?? ''), edOnly.reason)

  // ── 2. Hybrid: both signatures required ───────────────────────────────────
  const good = await verifyReceiptSignatureHybrid(v17, edSig, mlSig, pubPem, mlPubB64, KEY_ID)
  ok('hybrid verify accepts Ed25519 + ML-DSA-65 + matching key_id', good.valid && good.version === 'hosted-v1.7', good)
  const noKeyCheck = await verifyReceiptSignatureHybrid(v17, edSig, mlSig, pubPem, mlPubB64)
  ok('hybrid verify without an expected key id still verifies both signatures', noKeyCheck.valid, noKeyCheck)

  const missingMl = await verifyReceiptSignatureHybrid(v17, edSig, '', pubPem, mlPubB64, KEY_ID)
  ok('hybrid verify refuses an empty ML-DSA-65 signature', !missingMl.valid && /ml-dsa-65/.test(missingMl.reason ?? ''), missingMl.reason)
  const wrongMlKey = await verifyReceiptSignatureHybrid(v17, edSig, mlSigB64(canonical, otherMl.secretKey), pubPem, mlPubB64, KEY_ID)
  ok('hybrid verify refuses an ML-DSA-65 signature from another key', !wrongMlKey.valid && /ml-dsa-65/.test(wrongMlKey.reason ?? ''), wrongMlKey.reason)
  const mlOverOther = await verifyReceiptSignatureHybrid(v17, edSig, mlSigB64(canonical + ' ', ml.secretKey), pubPem, mlPubB64, KEY_ID)
  ok('hybrid verify refuses an ML-DSA-65 signature over other bytes', !mlOverOther.valid, mlOverOther.reason)
  const badEd = await verifyReceiptSignatureHybrid(v17, '0'.repeat(128), mlSig, pubPem, mlPubB64, KEY_ID)
  ok('hybrid verify refuses a bad Ed25519 signature even with a good ML-DSA-65 one', !badEd.valid, badEd.reason)

  // ── 3. key_id must match the expected key ─────────────────────────────────
  const wrongKid = await verifyReceiptSignatureHybrid(v17, edSig, mlSig, pubPem, mlPubB64, 'k-some-other-key')
  ok('hybrid verify refuses when the signed key_id differs from the expected key id', !wrongKid.valid && /key_id/.test(wrongKid.reason ?? ''), wrongKid.reason)
  const edKid = verifyReceiptSignature(v17, edSig, pubPem, 'k-some-other-key')
  ok('Ed25519 half also refuses a key_id mismatch', !edKid.valid && /key_id/.test(edKid.reason ?? ''), edKid.reason)

  // ── 4. Older versions are unchanged ───────────────────────────────────────
  const v12: Record<string, unknown> = { ...v17, schema_version: 'hosted-v1.2' }
  delete v12['alg']; delete v12['key_id']
  const v12Sig = sign(null, Buffer.from(canonicalOver(v12), 'utf8'), privateKey).toString('hex')
  const r12 = verifyReceiptSignature(v12, v12Sig, pubPem)
  ok('hosted-v1.2 still verifies on Ed25519 alone', r12.valid && r12.version === 'hosted-v1.2', r12)

  // ── 5. fetchAndVerify: signed key_id must equal /verify/pubkey key_id ─────
  async function serve(pubkeyKeyId: string | undefined, signed: Record<string, unknown>) {
    const text = canonicalOver(signed)
    const e = sign(null, Buffer.from(text, 'utf8'), privateKey).toString('hex')
    const m = mlSigB64(text, ml.secretKey)
    const srv = http.createServer((req, res) => {
      const url = req.url ?? '/'
      if (url.includes('/raw')) { res.writeHead(200, { 'Content-Type': 'text/plain' }); res.end(text); return }
      res.writeHead(200, { 'Content-Type': 'application/json' })
      if (url.includes('pubkey')) {
        res.end(JSON.stringify({ ...(pubkeyKeyId !== undefined ? { key_id: pubkeyKeyId } : {}), ed25519: { public_key: pubPem }, ml_dsa: { public_key: mlPubB64 } }))
        return
      }
      res.end(JSON.stringify({ receipt: { ...signed, signature: e, ml_dsa_signature: m }, receipt_id: signed['receipt_id'] }))
    })
    await new Promise<void>(r => srv.listen(0, '127.0.0.1', () => r()))
    const { port } = srv.address() as { port: number }
    const result = await fetchAndVerify(String(signed['receipt_id']), `http://127.0.0.1:${port}`)
    srv.close()
    return result
  }
  const fOk = await serve(KEY_ID, v17)
  ok('fetchAndVerify accepts a hosted-v1.7 receipt whose key_id equals the published key_id', fOk.valid, fOk.reason)
  const fBad = await serve('k-published-other', v17)
  ok('fetchAndVerify refuses a hosted-v1.7 receipt whose signed key_id differs from the published key_id',
     !fBad.valid && /key_id/.test(fBad.reason ?? ''), fBad.reason)
  const fNone = await serve(undefined, v17)
  ok('fetchAndVerify refuses a hosted-v1.7 receipt when /verify/pubkey publishes no key_id',
     !fNone.valid && /key_id/.test(fNone.reason ?? ''), fNone.reason)
  const fOld = await serve('k-anything', v12)
  ok('fetchAndVerify does not apply the key_id rule to hosted-v1.2', fOld.valid, fOld.reason)

  process.stdout.write(`\n${passed} passed, ${failed} failed\n`)
  process.exit(failed > 0 ? 1 : 0)
}

main().catch(err => { process.stdout.write(`FAIL unexpected error -- ${(err as Error).message}\n`); process.exit(1) })
