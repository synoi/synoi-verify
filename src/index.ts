export {
  jcsCanonicalize,
  verifyReceiptSignature,
  verifyEd25519Raw,
  verifyMlDsaRaw,
  canonicalPayload,
  canonicalPayloadForVersion,
  CANONICAL_FIELDS,
  OPTIONAL_CANONICAL_FIELDS,
  ALL_CANONICAL_FIELDS,
  CANONICAL_FIELDS_SCHEMA_VERSION,
  type CanonicalForm,
  type ReceiptPayload,
  type VerifyResult,
  RECEIPT_VERSION_REGISTRY,
  getReceiptVersion,
  resolveHostedVersions,
  checkVersionSemantics,
  HOSTED_V1_2_SCHEMA_VERSION,
  HOSTED_V1_3_SCHEMA_VERSION,
  HOSTED_V1_4_SCHEMA_VERSION,
  HOSTED_V1_6_SCHEMA_VERSION,
  GOAL_ID_RE,
  GOAL_FIELDS_REFUSED_WHEN_UNSIGNED,
  OPERATOR_OID_RE,
  REFUSED_WHEN_UNSIGNED,
  DEGRADED_REASON_CODES,
  INTEGRITY_GRADES,
  AGENT_REGISTRY_FIELDS,
  type ReceiptVersionEntry,
  type HostedFlatVersionEntry,
  type GapCdroVersionEntry,
  type HostedVersionId,
  type HostedResolution,
  type VersionCanonical,
  type VersionStatus,
  type IntegrityGrade,
  UNSIGNED_DEGRADED,
  UNSIGNED_FIELD,
  unsignedDegradedWarning,
  unsignedFieldWarning,
  type VerifyWarning,
  type VerifyWarningCode,
  verifyReceiptV2,
  RECEIPT_SCHEME_V2,
  V2_PAYLOAD_TYPE,
  type VerifyResultV2,
  type VerifyReceiptV2Input,
  verifyGapSelfSignedReceipt,
  RECEIPT_SCHEME_GAP_SELFSIGN,
  type VerifyResultGapSelfSign,
  type VerifyGapSelfSignedInput,
  verifyReceiptByScheme,
  type VerifyBySchemeInput,
  type VerifyBySchemeResult,
  type LegacyV1VerifyInput,
  renderReplayChain,
  type ReplayChainLink,
} from './verify'

export {
  selfTest,
  runSelfTest,
  loadVectors,
  defaultVectorsPath,
  type SelfTestVector,
  type SelfTestVectorSet,
  type SelfTestResult,
  type SelfTestCaseResult,
} from './selftest'

export { fetchAndVerify, type FetchAndVerifyResult } from './fetch'

export {
  verifyAuditPath,
  hexProofToBuffers,
  leafHash,
  internalHash,
  type ProofStep,
  type HexProofStep,
} from './merkle'

export {
  verifySynoiCountersignature,
  type SynoiCountersignatureBlock,
  type CountersignVerifyResult,
} from './countersign'

export {
  verifySynoiRecipe,
  type SignedRecipe,
  type RecipeVerifyResult,
} from './recipe'

export {
  verifyEvidenceBundle,
  EVIDENCE_BUNDLE_VERSION,
  GAP_RECEIPT_PAYLOAD_TYPE,
  STATE_ABSENCE_PAYLOAD_TYPE,
  type EvidenceBundle,
  type EvidenceBundleManifest,
  type PublicKeyBundle,
  type BundleVerifyReason,
  type BundleVerifyResult,
  type ReceiptVerifyDetail,
  type AbsenceVerifyDetail,
} from './bundle'

export {
  verifyJournalJoin,
  type JoinJournalEntry,
  type JoinReceipt,
  type JoinFailure,
  type JoinFailureCode,
  type JournalJoinResult,
} from './journal-join'

export {
  renderReceiptResult,
  formatReceiptRenderResult,
  renderOracleInput,
  extractSignerOids,
  sourceCursorLabel,
  recomputeValueHashOk,
  type ReceiptRenderResult,
  type RenderedOracleInput,
  type SignerOids,
  type OracleInputRaw,
} from './render'
