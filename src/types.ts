import type { ProofStep } from "./merkle";

/** Mirrors the server's apps/web/lib/audit-integrity/receipt.ts shapes. */

export interface SignedTreeHead {
  seq: number;
  merkleRoot: string;
  treeSize: number;
  prevCheckpointHash: string;
  /** This checkpoint's own hash - present on self-anchored (v2) heads. */
  checkpointHash?: string;
  fromTs: string;
  toTs: string;
  workspaceId: string;
  algorithm: "EdDSA";
  merkleVersion: number;
  treeAlgo: string;
  keyId: string;
  signedAt: string;
  signature: string;
}

export interface ProvenanceToken {
  /** v2 binds matchedPolicyId + the IFC verdict below; absent on legacy v1 receipts. */
  tokenVersion?: number;
  auditLogId: string;
  workspaceId: string;
  authorizedBy: string | null;
  authorizationChain: unknown;
  decision: string;
  toolName: string;
  /** v2: id of the policy rule the call matched, or null. */
  matchedPolicyId?: string | null;
  /** v2: IFC provenance tags that reached this call. */
  taintTags?: string[];
  /** v2: whether an IFC rule blocked/held this call. */
  taintBlocked?: boolean;
  /** v2: prior step(s) whose tainted value reached this sink. */
  taintSourceIds?: string[];
  /** v3: the ML flow judge's adjudication of an IFC hold on this call
   *  (released=true means the hold was converted to an allow). Absent on v1/v2. */
  mlAdjudication?: {
    verdict: string;
    confidence: number;
    released: boolean;
    model?: string;
  };
  createdAt: string;
  keyId: string;
  algorithm: "EdDSA";
  signature: string;
}

/** One hop in a receipt's delegation chain (operator hops may carry an approver signature). */
export interface OperatorHop {
  kind: "operator";
  resolvedBy: string;
  approvalId: string;
  decision: string;
  at: string;
  approverKeyId?: string;
  approverSignature?: string;
}

export interface AuditReceipt {
  version: 1;
  auditLogId: string;
  workspaceId: string;
  rowHash: string;
  leafHash: string;
  leafIndex: number;
  treeSize: number;
  inclusionPath: ProofStep[];
  signedTreeHead: SignedTreeHead;
  provenance?: ProvenanceToken;
}

/** A published JWKS (the GET /api/v1/audit/public-key shape). */
export interface Jwks {
  keys: Array<Record<string, unknown> & { kid?: string }>;
}

/**
 * An Agent Action Passport: a signed envelope (Certificate Transparency's SCT
 * applied to agent actions) that EMBEDS a provenance token verbatim and commits
 * (rowHash) to the audit leaf that will be sealed into the transparency log. Mirrors
 * the server's apps/web/lib/audit-integrity/passport.ts.
 */
export interface ActionPassport {
  passportVersion: number;
  kind: string;
  auditLogId: string;
  workspaceId: string;
  agentId: string;
  toolName: string;
  decision: string;
  riskScore: number;
  signalCategories: string[];
  rowHash: string;
  logId: string;
  issuedAt: string;
  expiresAt: string;
  provenance: ProvenanceToken;
  /** Commerce conformance block - present only on a commerce seal (COMMERCE_SEAL_KIND). */
  commerce?: CommerceSeal;
  keyId: string;
  algorithm: "EdDSA";
  signature: string;
}

/**
 * The commerce conformance block embedded in a Commerce Seal: a proof an agent
 * PURCHASE stayed within (or broke) the user/issuer's signed mandate. Carries the
 * mandate HASH (not the mandate). Mirrors the server's ActionPassportPayload.commerce.
 */
export interface CommerceSeal {
  sealVersion: 1;
  mandateId: string;
  mandateHash: string;
  amount: number;
  currency: string;
  merchant: string | null;
  category: string | null;
  cartHash: string | null;
  inScope: boolean;
  violatedClause: string | null;
}

export interface PassportChecks {
  /** kind tag + version recognized. */
  kind: boolean;
  /** outer envelope signature verifies under the resolved key. */
  signature: boolean;
  /** embedded provenance token signature verifies. */
  provenance: boolean;
  /** embedded provenance binds to the envelope (same action/decision/tool). */
  provenanceBinding: boolean;
  /** recomputed rowHash matches a row the verifier holds (null in this package - no row given). */
  rowBinding: boolean | null;
  /** the freshness window has passed (reported, NOT fatal: a genuine old proof stays valid). */
  expired: boolean;
  /** every human-approval (operator) hop's own signature verifies (null if none). */
  approver: boolean | null;
  /** commerce seal carries a well-formed `commerce` block (null on an action seal). */
  commerce: boolean | null;
}

/** Extra checks verifyCommerceSeal adds when the caller supplies the mandate. */
export interface CommerceSealChecks extends PassportChecks {
  /** the supplied mandate matches the seal (recomputed mandateHash). null when no mandate given. */
  mandateBinding: boolean | null;
  /** AxioRank's signed inScope is not refuted by re-running the mandate. null when no mandate given. */
  inScopeHonest: boolean | null;
}

/**
 * An Agent Commerce Reputation credential: a signed snapshot of an agent's
 * governed-purchase track record, presentable at checkout. Mirrors the server's
 * apps/web/lib/commerce/reputation.ts.
 */
export interface ReputationCredential {
  version: number;
  kind: string;
  workspaceId: string;
  agentId: string;
  inScopePurchases: number;
  outOfScopePurchases: number;
  firstPurchaseAt: string | null;
  lastPurchaseAt: string | null;
  asOf: string;
  keyId: string;
  algorithm: "EdDSA";
  signature: string;
}

export interface ReputationChecks {
  kind: boolean;
  signature: boolean;
}

export interface ReceiptChecks {
  leaf: boolean;
  inclusion: boolean;
  sthSignature: boolean;
  provenance: boolean | null;
  /** every human-approval (operator) hop's own signature verifies (null if none). */
  approver: boolean | null;
}

/** One witness co-signature over a signed tree head (split-view defense). */
export interface WitnessRecord {
  witness: string;
  keyId: string;
  signedAt: string;
  subjectHash: string;
  signature: string;
  meta?: Record<string, unknown>;
}

/** A public checkpoint head as served by /api/v1/audit/log/{logId}/checkpoints. */
export interface PublicCheckpoint {
  seq: number;
  signedTreeHead: SignedTreeHead | null;
  checkpointHash: string;
  batchHash: string;
  prevHash: string;
  rowCount: number;
  fromTs: string;
  toTs: string;
  purged: boolean;
  witnesses: WitnessRecord[];
}

/** Result of a single chain-link verification between two successive heads. */
export interface ChainLinkResult {
  ok: boolean;
  reason?: string;
}

export interface VerifyResult {
  ok: boolean;
  checks: ReceiptChecks;
  reason?: string;
}
