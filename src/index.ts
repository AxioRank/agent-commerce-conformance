import { canonicalize } from "./canonical";
import { verifyEd25519 } from "./ed25519";
import { leafHash, merkleRoot, verifyInclusion } from "./merkle";
import type {
  AuditReceipt,
  Jwks,
  OperatorHop,
  ProvenanceToken,
  ReceiptChecks,
  VerifyResult,
} from "./types";

export type {
  AuditReceipt,
  ChainLinkResult,
  Jwks,
  OperatorHop,
  ProvenanceToken,
  PublicCheckpoint,
  ReceiptChecks,
  SignedTreeHead,
  VerifyResult,
  WitnessRecord,
} from "./types";
export type { ProofStep } from "./merkle";
export { canonicalize } from "./canonical";
export { merkleRoot, leafHash, verifyInclusion } from "./merkle";
export { checkpointHash, verifySth, verifyChainLink, verifyChain } from "./chain";
export {
  type WitnessKey,
  sthSubjectHash,
  verifyWitnessRecord,
  countValidWitnesses,
} from "./witness";
export {
  type ToolLogEntry,
  type ToolLogProof,
  type ToolLogChecks,
  type ToolLogSignedTreeHead,
  toolLogEntryHash,
  verifyToolLogProof,
} from "./tool-log";
export {
  type ActionPassport,
  type CommerceSeal,
  type CommerceSealChecks,
  type PassportChecks,
  type ReputationChecks,
  type ReputationCredential,
} from "./types";
export { COMMERCE_SEAL_KIND, PASSPORT_KIND, verifyCommerceSeal, verifyPassport } from "./passport";
export { REPUTATION_KIND, verifyReputation } from "./reputation";
export {
  type CommerceMandate,
  type CommercePurchase,
  type MandateClause,
  type MandateVerdict,
  type PolicyTimeWindow,
  evaluateMandate,
  mandateHash,
  normalizeMandate,
} from "./commerce";

function keyByKid(jwks: Jwks): Map<string, unknown> {
  const m = new Map<string, unknown>();
  for (const k of jwks.keys ?? []) {
    if (typeof k.kid === "string") m.set(k.kid, k);
  }
  return m;
}

/**
 * Verify an AxioRank audit receipt OFFLINE against a published JWKS. No network,
 * no trust in AxioRank: it checks the leaf hash, folds the RFC 6962 inclusion
 * proof to the signed Merkle root, and verifies the Ed25519 signed tree head and
 * (if present) the delegation-provenance token against keys you pinned. Never
 * throws. Returns per-check results and the first failing reason.
 */
export function verifyReceipt(receipt: AuditReceipt, jwks: Jwks): VerifyResult {
  const empty: ReceiptChecks = {
    leaf: false,
    inclusion: false,
    sthSignature: false,
    provenance: null,
    approver: null,
  };
  if (!receipt || typeof receipt !== "object" || !receipt.signedTreeHead || !Array.isArray(receipt.inclusionPath)) {
    return { ok: false, checks: empty, reason: "malformed receipt" };
  }

  const byKid = keyByKid(jwks);
  const checks: ReceiptChecks = {
    leaf: leafHash(receipt.rowHash) === receipt.leafHash,
    inclusion: verifyInclusion({
      rowHashHex: receipt.rowHash,
      proof: receipt.inclusionPath,
      expectedRootHex: receipt.signedTreeHead.merkleRoot,
    }),
    sthSignature: false,
    provenance: null,
    approver: null,
  };

  const { signature: sthSig, ...sthPayload } = receipt.signedTreeHead;
  const sthJwk = byKid.get(sthPayload.keyId);
  checks.sthSignature = sthJwk ? verifyEd25519(sthPayload, sthSig, sthJwk) : false;

  if (receipt.provenance) {
    const { signature: pSig, ...pPayload } = receipt.provenance;
    const pJwk = byKid.get(pPayload.keyId);
    checks.provenance = pJwk ? verifyEd25519(pPayload, pSig, pJwk) : false;
    checks.approver = verifyApprovalHops(receipt.provenance.authorizationChain, receipt.workspaceId, byKid);
  }

  const reason = !checks.leaf
    ? "leaf hash mismatch"
    : !checks.inclusion
      ? "inclusion proof does not fold to the signed root"
      : !checks.sthSignature
        ? "signed tree head signature invalid or key not found"
        : checks.provenance === false
          ? "provenance token signature invalid or key not found"
          : checks.approver === false
            ? "approver signature invalid or key not found"
            : undefined;
  return { ok: reason === undefined, checks, reason };
}

/**
 * Verify the human-approval signature on every operator hop that carries one.
 * Returns null when no hop is signed, true when all signed hops verify, false on
 * the first failure. The chain is already authenticated by the provenance token
 * signature; this additionally proves the human approver's OWN signature.
 */
function verifyApprovalHops(chain: unknown, workspaceId: string, byKid: Map<string, unknown>): boolean | null {
  if (!Array.isArray(chain)) return null;
  let sawSigned = false;
  for (const hop of chain) {
    if (!hop || typeof hop !== "object" || (hop as { kind?: string }).kind !== "operator") continue;
    const h = hop as OperatorHop;
    if (!h.approverSignature || !h.approverKeyId) continue;
    sawSigned = true;
    const jwk = byKid.get(h.approverKeyId);
    const subject = {
      kind: "axiorank-approval-v1",
      approvalId: String(h.approvalId),
      decision: String(h.decision),
      resolvedBy: String(h.resolvedBy),
      workspaceId,
      at: String(h.at),
    };
    if (!jwk || !verifyEd25519(subject, h.approverSignature, jwk)) return false;
  }
  return sawSigned ? true : null;
}

/** Verify just the delegation-provenance token of a receipt. */
export function verifyProvenance(token: ProvenanceToken, jwks: Jwks): boolean {
  const byKid = keyByKid(jwks);
  const { signature, ...payload } = token;
  const jwk = byKid.get(payload.keyId);
  return jwk ? verifyEd25519(payload, signature, jwk) : false;
}

/**
 * CONVENIENCE: fetch the published JWKS. Independent verification means PINNING a
 * key out-of-band and passing it to verifyReceipt, NOT trusting a live fetch from
 * the same party that issued the receipt. Use this for tooling, never as your
 * trust anchor.
 */
export async function fetchJwks(baseUrl = "https://app.axiorank.com"): Promise<Jwks> {
  const res = await fetch(`${baseUrl.replace(/\/$/, "")}/api/v1/audit/public-key`);
  if (!res.ok) throw new Error(`failed to fetch JWKS: ${res.status}`);
  return (await res.json()) as Jwks;
}
