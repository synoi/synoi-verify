/**
 * test/journal-join.test.ts: Wave 3 R4-4 (P-4). Offline two-way join between a Vault journal export
 * and signed receipts. Synthetic refs and OIDs only.
 */
import { verifyJournalJoin, type JoinJournalEntry, type JoinReceipt } from '../src/journal-join'

let passed = 0, failed = 0
function ok(label: string, cond: boolean, detail?: string): void {
  if (cond) { passed++; console.log(`OK   ${label}`) }
  else { failed++; console.log(`FAIL ${label}${detail ? ' - ' + detail : ''}`) }
}

const good = (): { journal: JoinJournalEntry[]; receipts: JoinReceipt[] } => ({
  journal: [
    { receipt_id: 'ref-1', subject: 'vault.write', object_ref: 'scope-a' },
    { receipt_id: 'ref-1', subject: 'vault.receipt_link', object_ref: 'sha256:r1' },
  ],
  receipts: [{ oid: 'sha256:r1', body: { measured: { upstream_ref: 'ref-1' } } }],
})
const codes = (j: JoinJournalEntry[], r: JoinReceipt[]) => verifyJournalJoin(j, r).failures.map(f => f.code)

{ const g = good(); ok('matching journal and receipt pass', verifyJournalJoin(g.journal, g.receipts).ok) }
ok('empty inputs pass', verifyJournalJoin([], []).ok)
{ const g = good(); g.journal.pop(); ok('write with no link fails (link_missing)', codes(g.journal, g.receipts).includes('join.link_missing')) }
{ const g = good(); g.receipts.length = 0; ok('link with no receipt fails (receipt_missing)', codes(g.journal, g.receipts).includes('join.receipt_missing')) }
{ const g = good(); g.journal[1]!.object_ref = 'sha256:other'; ok('link naming another OID fails (mismatch)', codes(g.journal, g.receipts).includes('join.mismatch')) }
{ const g = good(); g.receipts[0]!.body.measured!.upstream_ref = 'ref-2'; const c = codes(g.journal, g.receipts); ok('receipt naming another ref fails both ways', c.includes('join.receipt_missing') && c.includes('join.receipt_without_journal'), c.join(',')) }
{ const g = good(); g.receipts.push({ oid: 'sha256:r2', body: { measured: { upstream_ref: 'ref-1' } } }); ok('a second receipt for one ref fails (duplicate_receipt)', codes(g.journal, g.receipts).includes('join.duplicate_receipt')) }
{ const g = good(); g.journal.push({ receipt_id: 'ref-1', subject: 'vault.receipt_link', object_ref: 'sha256:r2' }); ok('a second link fails (duplicate_link)', codes(g.journal, g.receipts).includes('join.duplicate_link')) }
{ const g = good(); g.journal.shift(); ok('a link with no write fails (link_without_write)', codes(g.journal, g.receipts).includes('join.link_without_write')) }
{ const g = good(); g.journal.length = 0; ok('a receipt with no journal entries fails (receipt_without_journal)', codes(g.journal, g.receipts).includes('join.receipt_without_journal')) }
{ const g = good(); g.receipts.push({ oid: 'sha256:x', body: {} }); ok('a receipt with no ref is ignored', verifyJournalJoin(g.journal, g.receipts).ok) }

console.log(`\n${passed} passed, ${failed} failed`)
if (failed > 0) process.exit(1)
