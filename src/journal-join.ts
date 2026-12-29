/**
 * journal-join.ts (Wave 3 R4-4, P-4): offline two-way check between a Vault journal export and the
 * signed receipts for governed writes. Pure: no I/O, no signature work (verify each receipt first).
 *
 * The journal holds, per write, a `vault.write` entry whose receipt_id is the call ref, and later a
 * `vault.receipt_link` entry with the same receipt_id and object_ref = the final receipt OID. The
 * signed receipt holds the same ref as measured.upstream_ref. Both directions must agree:
 *   journal -> receipt: every write entry has exactly one link entry, and a receipt with that OID
 *                       exists and names the same ref.
 *   receipt -> journal: every receipt that names a ref has a write entry and a link to its OID.
 * Any gap or mismatch is a chain integrity failure.
 */

export interface JoinJournalEntry { receipt_id: string; subject: string; object_ref: string }
export interface JoinReceipt { oid: string; body: { measured?: { upstream_ref?: string } } }

export type JoinFailureCode =
  | 'join.link_missing' | 'join.receipt_missing' | 'join.mismatch'
  | 'join.duplicate_link' | 'join.duplicate_receipt' | 'join.receipt_without_journal' | 'join.link_without_write'

export interface JoinFailure { code: JoinFailureCode; ref: string; detail: string }
export interface JournalJoinResult { ok: boolean; failures: JoinFailure[] }

export const WRITE_SUBJECT = 'vault.write'
export const LINK_SUBJECT = 'vault.receipt_link'

export function verifyJournalJoin(journal: readonly JoinJournalEntry[], receipts: readonly JoinReceipt[]): JournalJoinResult {
  const failures: JoinFailure[] = []
  const writes = new Map<string, number>()
  const links = new Map<string, string[]>()
  for (const e of journal) {
    if (e.subject === WRITE_SUBJECT) writes.set(e.receipt_id, (writes.get(e.receipt_id) ?? 0) + 1)
    else if (e.subject === LINK_SUBJECT) links.set(e.receipt_id, [...(links.get(e.receipt_id) ?? []), e.object_ref])
  }
  const byRef = new Map<string, string[]>()
  for (const r of receipts) {
    const ref = r.body.measured?.upstream_ref
    if (typeof ref === 'string') byRef.set(ref, [...(byRef.get(ref) ?? []), r.oid])
  }
  for (const [ref, n] of writes) {
    const l = links.get(ref) ?? []
    const rc = byRef.get(ref) ?? []
    if (n > 1) failures.push({ code: 'join.duplicate_receipt', ref, detail: `${n} journal write entries for one ref` })
    if (l.length === 0) failures.push({ code: 'join.link_missing', ref, detail: 'no link entry names a final receipt' })
    else if (l.length > 1) failures.push({ code: 'join.duplicate_link', ref, detail: `${l.length} link entries` })
    else if (rc.length === 0) failures.push({ code: 'join.receipt_missing', ref, detail: 'no signed receipt names this ref' })
    else if (rc.length > 1) failures.push({ code: 'join.duplicate_receipt', ref, detail: `${rc.length} receipts name this ref` })
    else if (l[0] !== rc[0]) failures.push({ code: 'join.mismatch', ref, detail: 'the journal link names a different receipt OID' })
  }
  for (const ref of links.keys()) {
    if (!writes.has(ref)) failures.push({ code: 'join.link_without_write', ref, detail: 'a link entry has no write entry' })
  }
  for (const [ref, oids] of byRef) {
    if (!writes.has(ref)) failures.push({ code: 'join.receipt_without_journal', ref, detail: `receipt ${oids[0]} names a ref with no journal write entry` })
  }
  return { ok: failures.length === 0, failures }
}
