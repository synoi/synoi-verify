/**
 * test/receipt-version-v1-6.test.ts: Wave 3 (X-2 / Q-17).
 *
 *   - hosted-v1.6 ("goal-bound"): the hosted-v1.2 field list plus goal_id
 *     (REQUIRED) and attribution_envelope_hash (signed when present). Both are
 *     inside the signed bytes, so changing or stripping either fails the
 *     signature.
 *   - A receipt carrying goal_id or attribution_envelope_hash under any version
 *     below hosted-v1.6 is REFUSED, not shown with a warning: an older verifier
 *     must never show a receipt as goal-bound.
 *   - hosted-v1.0 to v1.4 vectors without the goal fields verify as before.
 *
 * Independent mirror: the field lists are written out here, not imported.
 */

import { generateKeyPairSync, sign } from 'node:crypto'
import {
  verifyReceiptSignature,
  getReceiptVersion,
  RECEIPT_VERSION_REGISTRY,
} from '../src/verify'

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
const V1_6_REQUIRED = [
  'action_class', 'decision', 'degraded', 'goal_id', 'integrity_grade', 'oid_hex',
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

const GOAL = 'g-01J9Z3K4M5N6P7Q8R9S0T1V2W3'
const STANDING = 'g-standing-sys_demo-1'
const ENVELOPE = 'ab'.repeat(32)
const base: Record<string, unknown> = {
  receipt_id: 'dr-w3-1', tenant_id: 'tenant-w3', decision: 'allow', action_class: 'B',
  risk_level: 'medium', oid_hex: 'cd'.repeat(32), recorded_at: 1798675200000, sequence: 7,
  policy_versions: '[]',
}
const v16: Record<string, unknown> = {
  ...base, schema_version: 'hosted-v1.6', goal_id: GOAL, attribution_envelope_hash: ENVELOPE,
  degraded: false, integrity_grade: 'A',
}
const sig16 = signOver(V1_6_FIELDS, v16)

// ── 1. Registry entry ───────────────────────────────────────────────────────
const e16 = getReceiptVersion('hosted-v1.6')
const fieldsOf = (e: ReturnType<typeof getReceiptVersion>): string[] =>
  e && e.family === 'hosted-flat' ? [...e.required_fields, ...e.optional_fields].sort() : []
ok('hosted-v1.6 is registered, explicit schema_version, status legacy (hosted-v1.7 is current)',
   e16?.family === 'hosted-flat' && e16.schema_version === 'hosted-v1.6' && e16.status === 'legacy', e16)
ok('hosted-v1.6 signs the hosted-v1.2 field set + goal_id + attribution_envelope_hash',
   JSON.stringify(fieldsOf(e16)) === JSON.stringify([...V1_6_FIELDS].sort()), fieldsOf(e16))
ok('hosted-v1.6 required = hosted-v1.2 required + goal_id',
   e16?.family === 'hosted-flat' && JSON.stringify([...e16.required_fields].sort()) === JSON.stringify(V1_6_REQUIRED), e16)
ok('hosted-v1.6 degraded_rule required, no unsigned display fields',
   e16?.family === 'hosted-flat' && e16.degraded_rule === 'required' && e16.display_unsigned.length === 0)
for (const id of ['hosted-v1.0', 'hosted-v1.1', 'hosted-v1.2', 'hosted-v1.3', 'hosted-v1.4']) {
  const f = fieldsOf(getReceiptVersion(id))
  ok(`${id} does not sign goal_id or attribution_envelope_hash`,
     !f.includes('goal_id') && !f.includes('attribution_envelope_hash'))
}
// The vendored vectors/receipt-versions.json is a byte copy of synoi-gap's file, so it
// is not edited here. synoi-gap registers hosted-v1.6 first; then re-vendor (deferred).
ok('registry lists hosted-v1.6 second to last among the hosted ids (hosted-v1.7 is last)',
   JSON.stringify(RECEIPT_VERSION_REGISTRY.filter((e) => e.family === 'hosted-flat').map((e) => e.id).slice(-2)) ===
   JSON.stringify(['hosted-v1.6', 'hosted-v1.7']))

// ── 2. A valid goal-bound receipt verifies ──────────────────────────────────
const r16 = verifyReceiptSignature(v16, sig16, pubPem)
ok('hosted-v1.6 receipt verifies as hosted-v1.6', r16.valid && r16.version === 'hosted-v1.6', r16)
ok('hosted-v1.6: goal_id and attribution_envelope_hash are signed fields',
   r16.signed_fields?.includes('goal_id') === true && r16.signed_fields?.includes('attribution_envelope_hash') === true, r16.signed_fields)
ok('hosted-v1.6: no warnings', r16.warnings?.length === 0, r16.warnings)
{
  const noEnv: Record<string, unknown> = { ...v16 }
  delete noEnv['attribution_envelope_hash']
  const r = verifyReceiptSignature(noEnv, signOver(V1_6_FIELDS, noEnv), pubPem)
  ok('hosted-v1.6 without attribution_envelope_hash verifies (optional)', r.valid && r.version === 'hosted-v1.6', r)
  const st: Record<string, unknown> = { ...v16, goal_id: STANDING }
  const rs = verifyReceiptSignature(st, signOver(V1_6_FIELDS, st), pubPem)
  ok('hosted-v1.6 standing goal id verifies', rs.valid && rs.version === 'hosted-v1.6', rs)
}

// ── 3. Tamper-fail ──────────────────────────────────────────────────────────
const tamper: Array<[string, unknown]> = [
  ['goal_id', 'g-01J9Z3K4M5N6P7Q8R9S0T1V2W4'],
  ['attribution_envelope_hash', 'cd'.repeat(32)],
  ['decision', 'deny'],
  ['tenant_id', 'tenant-other'],
]
for (const [f, v] of tamper) {
  ok(`tamper hosted-v1.6: changing ${f} fails`, !verifyReceiptSignature({ ...v16, [f]: v }, sig16, pubPem).valid)
}
{
  const stripped: Record<string, unknown> = { ...v16 }
  delete stripped['goal_id']
  const r = verifyReceiptSignature(stripped, sig16, pubPem)
  ok('strip hosted-v1.6: removing goal_id fails as a missing required field', !r.valid && /goal_id/.test(r.reason ?? ''), r.reason)
  const noGoalSigned = signOver(V1_6_FIELDS, stripped)
  const r2 = verifyReceiptSignature(stripped, noGoalSigned, pubPem)
  ok('hosted-v1.6 signed WITHOUT goal_id is refused (required), even with a good signature',
     !r2.valid && /goal_id/.test(r2.reason ?? ''), r2.reason)
  const noEnv: Record<string, unknown> = { ...v16 }
  delete noEnv['attribution_envelope_hash']
  ok('strip hosted-v1.6: removing attribution_envelope_hash fails against the original signature',
     !verifyReceiptSignature(noEnv, sig16, pubPem).valid)
}
for (const g of ['', 'goal-1', 'g-', 'g-has space', 'g-' + 'x'.repeat(81), 7, null]) {
  const p: Record<string, unknown> = { ...v16, goal_id: g }
  const r = verifyReceiptSignature(p, signOver(V1_6_FIELDS, p), pubPem)
  ok(`hosted-v1.6 goal_id ${JSON.stringify(g)} fails even though signed`, !r.valid && /goal_id/.test(r.reason ?? ''), r.reason)
}
for (const h of ['AB'.repeat(32), 'ab'.repeat(31), 'zz'.repeat(32), 5]) {
  const p: Record<string, unknown> = { ...v16, attribution_envelope_hash: h }
  const r = verifyReceiptSignature(p, signOver(V1_6_FIELDS, p), pubPem)
  ok(`hosted-v1.6 attribution_envelope_hash ${JSON.stringify(h)} fails even though signed`,
     !r.valid && /attribution_envelope_hash/.test(r.reason ?? ''), r.reason)
}

// ── 4. Older versions never show a receipt as goal-bound ────────────────────
const older: Array<[string, string[], Record<string, unknown>]> = [
  ['hosted-v1.2', V1_2_FIELDS, { schema_version: 'hosted-v1.2', degraded: false, integrity_grade: 'A' }],
  ['hosted-v1.3', V1_2_FIELDS, { schema_version: 'hosted-v1.3', grant_oid: 'sha256:' + 'aa'.repeat(32), degraded: false, integrity_grade: 'A' }],
  ['hosted-v1.4', [...V1_2_FIELDS, 'approver_oid'], { schema_version: 'hosted-v1.4', approver_oid: 'oid-' + 'ab'.repeat(32), degraded: false, integrity_grade: 'A' }],
  ['unversioned hosted-v1.1', V1_1_FIELDS, { degraded: false }],
]
for (const [name, fields, extra] of older) {
  const clean: Record<string, unknown> = { ...base, ...extra }
  ok(`${name} without goal fields still verifies`, verifyReceiptSignature(clean, signOver(fields, clean), pubPem).valid)
  for (const [f, v] of [['goal_id', GOAL], ['attribution_envelope_hash', ENVELOPE]] as const) {
    const carry: Record<string, unknown> = { ...clean, [f]: v }
    // Signed over the clean fields: the extra field is outside the signed bytes.
    const r = verifyReceiptSignature(carry, signOver(fields, clean), pubPem)
    ok(`${name} carrying ${f} is refused, not shown`, !r.valid && new RegExp(f).test(r.reason ?? ''), r.reason)
  }
}
{
  // The v1.6 body relabelled as hosted-v1.2: refused, so it can never read as goal-bound.
  const relabel: Record<string, unknown> = { ...v16, schema_version: 'hosted-v1.2' }
  const r = verifyReceiptSignature(relabel, sig16, pubPem)
  ok('hosted-v1.6 receipt relabelled hosted-v1.2 fails', !r.valid, r)
  const unversioned: Record<string, unknown> = { ...v16 }
  delete unversioned['schema_version']
  ok('hosted-v1.6 receipt with schema_version stripped fails', !verifyReceiptSignature(unversioned, sig16, pubPem).valid)
}

process.stdout.write(`\n${passed} passed, ${failed} failed\n`)
process.exit(failed === 0 ? 0 : 1)
