/**
 * test/receipt-version-v1-7.test.ts: Wave 3 fix pass 5 (F4-01, F4-13).
 *
 *   - hosted-v1.7 ("crypto-agile"): alg and key_id are signed and REQUIRED. Only alg
 *     "ed25519+ml-dsa-65" is allowed; an unknown alg, "none" (any case) and a downgrade
 *     to "ed25519" are refused even when the signature is good.
 *   - A receipt carrying alg or key_id under any version below hosted-v1.7 is REFUSED.
 *   - hosted-v1.6 stays verifiable as legacy.
 *   - Every conformance vector in vectors/receipt-v1-7-vectors.json (a byte copy of the
 *     synoi-gap file) gives the expected result.
 *
 * Independent mirror: the field lists are written out here, not imported.
 */

import { createHash, generateKeyPairSync, sign } from 'node:crypto'
import { existsSync, readFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
// F5-03: verifyReceiptSignature now refuses hosted-v1.7 (it needs both signatures). This file tests the Ed25519 half
// (registry rules, refusals, tamper checks), so it uses verifyReceiptEd25519Half under the old local name. The
// hybrid and key_id rules are in receipt-version-v1-7-hybrid.test.ts.
import { verifyReceiptEd25519Half as verifyReceiptSignature, getReceiptVersion } from '../src/verify'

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

// ── Independent mirror ──────────────────────────────────────────────────────
const V1_1_FIELDS = [
  'action_class', 'action_payload_hash', 'approver_ref', 'cited_oracle_inputs',
  'decision', 'decision_subject_oid', 'degraded', 'gateway_manifest_sha256',
  'grant_oid', 'intent_oid', 'oid_hex', 'policy_versions', 'prev', 'receipt_id',
  'recorded_at', 'replayed_after', 'risk_level', 'rule_id', 'sequence',
  'session_id', 'state_sha256', 'status', 'subject_oid', 'target_class',
  'target_id', 'tenant_id',
]
const V1_2_FIELDS = [...V1_1_FIELDS, 'agent_id', 'degraded_reason', 'integrity_grade', 'owner_oid', 'schema_version']
const V1_6_FIELDS = [...V1_2_FIELDS, 'attribution_envelope_hash', 'goal_id']
const V1_7_FIELDS = [...V1_2_FIELDS, 'alg', 'approver_oid', 'attribution_envelope_hash', 'goal_id', 'key_id']
const V1_7_REQUIRED = [
  'action_class', 'alg', 'decision', 'degraded', 'integrity_grade', 'key_id', 'oid_hex',
  'receipt_id', 'recorded_at', 'risk_level', 'schema_version', 'tenant_id',
]

function canonicalOver(fields: string[], payload: Record<string, unknown>): string {
  const obj: Record<string, unknown> = {}
  for (const k of [...fields].sort()) if (payload[k] !== undefined && payload[k] !== null) obj[k] = payload[k]
  return JSON.stringify(obj)
}
const { privateKey, publicKey } = generateKeyPairSync('ed25519')
const pubPem = publicKey.export({ type: 'spki', format: 'pem' }) as string
const signOver = (fields: string[], p: Record<string, unknown>): string =>
  sign(null, Buffer.from(canonicalOver(fields, p), 'utf8'), privateKey).toString('hex')
/** Verify a payload the way a signer honouring the version's field list would have signed it. */
const verifyAs = (fields: string[], p: Record<string, unknown>) =>
  verifyReceiptSignature(p, signOver(fields, p), pubPem)

const base: Record<string, unknown> = {
  receipt_id: 'dr-w3-17', tenant_id: 'tenant-w3', decision: 'allow', action_class: 'B',
  risk_level: 'medium', oid_hex: 'cd'.repeat(32), recorded_at: 1798675200000, sequence: 7,
  policy_versions: '[]',
}
const ALG = 'ed25519+ml-dsa-65'
const KEY_ID = 'k-test-v17-01'
const v17: Record<string, unknown> = {
  ...base, schema_version: 'hosted-v1.7', degraded: false, integrity_grade: 'A', alg: ALG, key_id: KEY_ID,
}

// ── 1. Registry entry ───────────────────────────────────────────────────────
const e17 = getReceiptVersion('hosted-v1.7')
const e16 = getReceiptVersion('hosted-v1.6')
const fieldsOf = (e: ReturnType<typeof getReceiptVersion>): string[] =>
  e && e.family === 'hosted-flat' ? [...e.required_fields, ...e.optional_fields].sort() : []
ok('hosted-v1.7 is registered, explicit schema_version, status current',
   e17?.family === 'hosted-flat' && e17.schema_version === 'hosted-v1.7' && e17.status === 'current', e17)
ok('hosted-v1.7 signs the hosted-v1.2 field set + alg, key_id, goal_id, attribution_envelope_hash, approver_oid',
   JSON.stringify(fieldsOf(e17)) === JSON.stringify([...V1_7_FIELDS].sort()), fieldsOf(e17))
ok('hosted-v1.7 required fields: alg and key_id required, goal_id optional',
   e17?.family === 'hosted-flat' && JSON.stringify([...e17.required_fields].sort()) === JSON.stringify(V1_7_REQUIRED), e17)
ok('hosted-v1.7 degraded_rule required, no unsigned display fields',
   e17?.family === 'hosted-flat' && e17.degraded_rule === 'required' && e17.display_unsigned.length === 0)
ok('hosted-v1.6 is legacy', e16?.status === 'legacy', e16?.status)
for (const id of ['hosted-v1.0', 'hosted-v1.1', 'hosted-v1.2', 'hosted-v1.3', 'hosted-v1.4', 'hosted-v1.6']) {
  const f = fieldsOf(getReceiptVersion(id))
  ok(`${id} does not sign alg or key_id`, !f.includes('alg') && !f.includes('key_id'))
}

// ── 2. A valid hosted-v1.7 receipt verifies ─────────────────────────────────
const r17 = verifyAs(V1_7_FIELDS, v17)
ok('hosted-v1.7 receipt verifies as hosted-v1.7', r17.valid && r17.version === 'hosted-v1.7', r17)
ok('hosted-v1.7: alg and key_id are signed fields',
   r17.signed_fields?.includes('alg') === true && r17.signed_fields?.includes('key_id') === true, r17.signed_fields)
ok('hosted-v1.7: no warnings', r17.warnings?.length === 0, r17.warnings)
{
  const withGoal: Record<string, unknown> = { ...v17, goal_id: 'g-01J9Z3K4M5N6P7Q8R9S0T1V2W3', attribution_envelope_hash: 'ab'.repeat(32) }
  const r = verifyAs(V1_7_FIELDS, withGoal)
  ok('hosted-v1.7 with goal_id and attribution_envelope_hash verifies (both optional)', r.valid && r.version === 'hosted-v1.7', r)
  const withApprover: Record<string, unknown> = { ...v17, approver_oid: 'oid-' + 'ab'.repeat(32) }
  const ra = verifyAs(V1_7_FIELDS, withApprover)
  ok('hosted-v1.7 with approver_oid verifies (optional)', ra.valid && ra.version === 'hosted-v1.7', ra)
  const badGoal: Record<string, unknown> = { ...v17, goal_id: 'goal-1' }
  const rg = verifyAs(V1_7_FIELDS, badGoal)
  ok('hosted-v1.7 goal_id that is present but malformed fails even though signed', !rg.valid && /goal_id/.test(rg.reason ?? ''), rg.reason)
  const badApprover: Record<string, unknown> = { ...v17, approver_oid: 'alice' }
  const rb = verifyAs(V1_7_FIELDS, badApprover)
  ok('hosted-v1.7 approver_oid that is present but malformed fails even though signed', !rb.valid && /approver_oid/.test(rb.reason ?? ''), rb.reason)
}

// ── 3. alg allowlist: refused even with a good signature ────────────────────
for (const alg of ['rsa-pss', 'none', 'NONE', 'None', 'ed25519', 'ED25519', 'ml-dsa-65', 'ed25519+ml-dsa-65 ', '', 7, true]) {
  const p: Record<string, unknown> = { ...v17, alg }
  const r = verifyAs(V1_7_FIELDS, p)
  ok(`hosted-v1.7 alg ${JSON.stringify(alg)} is refused even though signed`, !r.valid && /alg/.test(r.reason ?? ''), r.reason)
}
{
  const p: Record<string, unknown> = { ...v17, alg: 'ed25519' }
  const r = verifyAs(V1_7_FIELDS, p)
  ok('hosted-v1.7 downgrade to ed25519 alone: reason says downgrade', !r.valid && /downgrade/.test(r.reason ?? ''), r.reason)
}

// ── 4. Missing alg / key_id ─────────────────────────────────────────────────
for (const f of ['alg', 'key_id']) {
  const p: Record<string, unknown> = { ...v17 }
  delete p[f]
  const r = verifyAs(V1_7_FIELDS, p)
  ok(`hosted-v1.7 without ${f} is refused even with a good signature`, !r.valid && new RegExp(f).test(r.reason ?? ''), r.reason)
  ok(`strip hosted-v1.7: removing ${f} fails against the original signature`,
     !verifyReceiptSignature(p, signOver(V1_7_FIELDS, v17), pubPem).valid)
}
for (const k of ['', 7, null, true]) {
  const p: Record<string, unknown> = { ...v17, key_id: k }
  const r = verifyAs(V1_7_FIELDS, p)
  ok(`hosted-v1.7 key_id ${JSON.stringify(k)} is refused even though signed`, !r.valid && /key_id/.test(r.reason ?? ''), r.reason)
}

// ── 5. Tamper-fail ──────────────────────────────────────────────────────────
const sig17 = signOver(V1_7_FIELDS, v17)
for (const [f, v] of [['alg', 'ed25519'], ['key_id', 'k-other'], ['decision', 'deny'], ['schema_version', 'hosted-v1.6']] as const) {
  ok(`tamper hosted-v1.7: changing ${f} fails`, !verifyReceiptSignature({ ...v17, [f]: v }, sig17, pubPem).valid)
}

// ── 6. Versions below hosted-v1.7 never carry alg or key_id ─────────────────
const older: Array<[string, string[], Record<string, unknown>]> = [
  ['hosted-v1.2', V1_2_FIELDS, { schema_version: 'hosted-v1.2', degraded: false, integrity_grade: 'A' }],
  ['hosted-v1.3', V1_2_FIELDS, { schema_version: 'hosted-v1.3', grant_oid: 'sha256:' + 'aa'.repeat(32), degraded: false, integrity_grade: 'A' }],
  ['hosted-v1.4', [...V1_2_FIELDS, 'approver_oid'], { schema_version: 'hosted-v1.4', approver_oid: 'oid-' + 'ab'.repeat(32), degraded: false, integrity_grade: 'A' }],
  ['hosted-v1.6', V1_6_FIELDS, { schema_version: 'hosted-v1.6', goal_id: 'g-a', degraded: false, integrity_grade: 'A' }],
  ['unversioned hosted-v1.1', V1_1_FIELDS, { degraded: false }],
]
for (const [name, fields, extra] of older) {
  const clean: Record<string, unknown> = { ...base, ...extra }
  ok(`${name} without alg or key_id still verifies`, verifyAs(fields, clean).valid)
  for (const [f, v] of [['alg', ALG], ['key_id', KEY_ID]] as const) {
    const carry: Record<string, unknown> = { ...clean, [f]: v }
    // Signed over the clean fields: the extra field is outside the signed bytes.
    const r = verifyReceiptSignature(carry, signOver(fields, clean), pubPem)
    ok(`${name} carrying ${f} is refused`, !r.valid && new RegExp(f).test(r.reason ?? ''), r.reason)
  }
}
{
  const legacy: Record<string, unknown> = { ...base, schema_version: 'hosted-v1.6', goal_id: 'g-a', degraded: false, integrity_grade: 'A' }
  const r = verifyAs(V1_6_FIELDS, legacy)
  ok('legacy hosted-v1.6 receipt still verifies as hosted-v1.6', r.valid && r.version === 'hosted-v1.6', r)
  const relabel: Record<string, unknown> = { ...v17, schema_version: 'hosted-v1.6', goal_id: 'g-a' }
  ok('hosted-v1.7 receipt relabelled hosted-v1.6 fails', !verifyReceiptSignature(relabel, sig17, pubPem).valid)
  const stripped: Record<string, unknown> = { ...v17 }
  delete stripped['schema_version']
  ok('hosted-v1.7 receipt with schema_version stripped fails', !verifyReceiptSignature(stripped, sig17, pubPem).valid)
}

// ── 7. Conformance vectors ──────────────────────────────────────────────────
interface Vector {
  id: string; expect: 'accept' | 'refuse'; reason_code?: string
  receipt: Record<string, unknown>; canonical?: string; canonical_sha256?: string
}
const vendoredPath = resolve(__dirname, '..', 'vectors', 'receipt-v1-7-vectors.json')
ok('vectors/receipt-v1-7-vectors.json exists', existsSync(vendoredPath))
if (existsSync(vendoredPath)) {
  const doc = JSON.parse(readFileSync(vendoredPath, 'utf8')) as { allowed_alg: string; vectors: Vector[] }
  ok('vectors: allowed_alg is ed25519+ml-dsa-65', doc.allowed_alg === ALG, doc.allowed_alg)
  ok('vectors: the six expected ids are present',
     JSON.stringify(doc.vectors.map((v) => v.id)) === JSON.stringify([
       'V17_ACCEPT', 'V17_REFUSE_UNKNOWN_ALG', 'V17_REFUSE_ALG_NONE', 'V17_REFUSE_DOWNGRADE_ED25519',
       'V16_REFUSE_CARRYING_ALG', 'V16_REFUSE_CARRYING_KEY_ID']), doc.vectors.map((v) => v.id))
  for (const v of doc.vectors) {
    const version = v.receipt['schema_version'] as string
    // A signer honouring the version's field list (hosted-v1.6 cannot sign alg or key_id).
    const fields = version === 'hosted-v1.7' ? V1_7_FIELDS : V1_6_FIELDS
    const r = verifyAs(fields, v.receipt)
    if (v.expect === 'accept') {
      ok(`vector ${v.id}: accepted as ${version}`, r.valid && r.version === version, r)
      if (v.canonical !== undefined) {
        ok(`vector ${v.id}: canonical bytes match`, r.canonical_payload === v.canonical, r.canonical_payload)
        ok(`vector ${v.id}: canonical_sha256 matches`,
           createHash('sha256').update(v.canonical, 'utf8').digest('hex') === v.canonical_sha256)
      }
    } else {
      ok(`vector ${v.id}: refused (${v.reason_code})`, !r.valid, r)
    }
  }
  // Drift check against the synoi-gap file when it is reachable.
  const gapDir = process.env['SYNOI_GAP_DIR'] ?? resolve(__dirname, '..', '..', 'synoi-gap')
  const upstreamPath = join(gapDir, 'schemas', 'receipt-v1-7-vectors.json')
  if (existsSync(upstreamPath)) {
    const up = readFileSync(upstreamPath, 'utf8').replace(/\r\n/g, '\n')
    const local = readFileSync(vendoredPath, 'utf8').replace(/\r\n/g, '\n')
    ok(`vendored receipt-v1-7-vectors.json is identical to ${upstreamPath}`, up === local,
       're-copy vectors/receipt-v1-7-vectors.json from synoi-gap')
  } else {
    process.stdout.write(`SKIP synoi-gap v1.7 vectors drift check: ${upstreamPath} not present\n`)
  }
}

process.stdout.write(`\n${passed} passed, ${failed} failed\n`)
process.exit(failed === 0 ? 0 : 1)
