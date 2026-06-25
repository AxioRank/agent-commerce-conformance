import { type CommerceMandate, evaluateMandate, mandateHash } from "./commerce";
import { verifyEd25519 } from "./ed25519";
import type { ActionPassport, CommerceSeal, CommerceSealChecks, Jwks, OperatorHop, PassportChecks } from "./types";

/**
 * Offline verification of an Agent Action Passport - a portable, Ed25519-signed
 * proof-of-governance for one agent action. KEEP IN LOCKSTEP with the server's
 * apps/web/lib/audit-integrity/passport.ts verifyPassportOffline. No trust in
 * AxioRank: pin the published JWKS, verify the passport.
 *
 * A passport is the Certificate-Transparency SCT for an agent action: it commits to
 * the audit leaf (rowHash) that will be sealed into the transparency log and embeds
 * the same provenance token the eventual full receipt (verifyReceipt) carries. The
 * outer signature additionally binds the freshness window + the kind domain tag.
 * Expiry is reported, not fatal: a genuine old proof stays valid for audit; a live
 * handshake weights expiry.
 */

export const PASSPORT_KIND = "axiorank-action-passport-v1";
/** Domain tag for a Commerce Conformance Seal (an action seal + a `commerce` block). */
export const COMMERCE_SEAL_KIND = "axiorank-commerce-seal-v1";
const CLOCK_SKEW_MS = 60_000;

/** A commerce seal carries a well-formed commerce block. */
function commerceWellFormed(c: unknown): c is CommerceSeal {
  if (!c || typeof c !== "object") return false;
  const s = c as Record<string, unknown>;
  return (
    typeof s.mandateId === "string" &&
    typeof s.mandateHash === "string" &&
    typeof s.amount === "number" &&
    typeof s.currency === "string" &&
    typeof s.inScope === "boolean"
  );
}

export function verifyPassport(
  passport: ActionPassport,
  jwks: Jwks,
  opts: { nowMs?: number } = {},
): { ok: boolean; checks: PassportChecks; reason?: string } {
  const empty: PassportChecks = {
    kind: false,
    signature: false,
    provenance: false,
    provenanceBinding: false,
    rowBinding: null,
    expired: false,
    approver: null,
    commerce: null,
  };
  if (
    !passport ||
    typeof passport !== "object" ||
    typeof passport.signature !== "string" ||
    !passport.provenance ||
    typeof passport.provenance !== "object"
  ) {
    return { ok: false, checks: empty, reason: "malformed passport" };
  }

  const byKid = new Map<string, unknown>();
  for (const k of jwks.keys ?? []) {
    if (typeof k.kid === "string") byKid.set(k.kid, k);
  }

  const isCommerce = passport.kind === COMMERCE_SEAL_KIND;
  const kind = (passport.kind === PASSPORT_KIND || isCommerce) && passport.passportVersion === 1;

  const { signature, ...payload } = passport;
  const jwk = byKid.get(payload.keyId);
  const signatureOk = kind && jwk ? verifyEd25519(payload, signature, jwk) : false;

  const { signature: pSig, ...pPayload } = passport.provenance;
  const pJwk = byKid.get(pPayload.keyId);
  const provenanceOk = pJwk ? verifyEd25519(pPayload, pSig, pJwk) : false;

  const provenanceBinding =
    passport.provenance.auditLogId === passport.auditLogId &&
    passport.provenance.workspaceId === passport.workspaceId &&
    passport.provenance.decision === passport.decision &&
    passport.provenance.toolName === passport.toolName;

  const now = opts.nowMs ?? Date.now();
  const expired = now > new Date(passport.expiresAt).getTime() + CLOCK_SKEW_MS;

  const approver = verifyApprovalHops(passport.provenance.authorizationChain, passport.workspaceId, byKid);

  const commerce = isCommerce ? commerceWellFormed(passport.commerce) : null;

  const checks: PassportChecks = {
    kind,
    signature: signatureOk,
    provenance: provenanceOk,
    provenanceBinding,
    rowBinding: null,
    expired,
    approver,
    commerce,
  };

  const reason = !kind
    ? "unrecognized passport kind or version"
    : !signatureOk
      ? "passport signature invalid or key not found"
      : !provenanceOk
        ? "embedded provenance token signature invalid or key not found"
        : !provenanceBinding
          ? "embedded provenance does not bind to the passport envelope"
          : commerce === false
            ? "commerce seal missing or malformed commerce block"
            : approver === false
              ? "approver signature invalid or key not found"
              : undefined;

  return { ok: reason === undefined, checks, reason };
}

/**
 * Verify a Commerce Conformance Seal OFFLINE. Runs full passport verification and,
 * when the caller supplies the mandate out-of-band, additionally confirms the seal
 * references that exact mandate (mandateBinding) and that AxioRank's signed inScope
 * verdict is not refuted by re-running the mandate over the seal's purchase fields
 * (inScopeHonest - refute-only; per-item caps are bound by cartHash, not re-derived
 * here). KEEP IN LOCKSTEP with the server's verifyCommerceSeal.
 */
export function verifyCommerceSeal(
  seal: ActionPassport,
  jwks: Jwks,
  opts: { mandate?: CommerceMandate; nowMs?: number } = {},
): { ok: boolean; checks: CommerceSealChecks; reason?: string } {
  const base = verifyPassport(seal, jwks, { nowMs: opts.nowMs });
  let mandateBinding: boolean | null = null;
  let inScopeHonest: boolean | null = null;
  const c = seal?.commerce;

  if (base.ok && c && opts.mandate) {
    mandateBinding = mandateHash(opts.mandate) === c.mandateHash;
    if (mandateBinding) {
      const recheck = evaluateMandate(
        {
          amount: c.amount,
          currency: c.currency,
          merchant: c.merchant,
          category: c.category,
          at: new Date(seal.issuedAt),
        },
        opts.mandate,
      );
      inScopeHonest = !(recheck.inScope === false && c.inScope === true);
    } else {
      inScopeHonest = false;
    }
  }

  const checks: CommerceSealChecks = { ...base.checks, mandateBinding, inScopeHonest };
  const reason =
    base.reason ??
    (mandateBinding === false
      ? "mandate does not match the seal (mandateHash mismatch)"
      : inScopeHonest === false
        ? "seal claims in-scope but the mandate refutes it"
        : undefined);
  return { ok: reason === undefined, checks, reason };
}

/**
 * Verify the human-approval signature on every operator hop that carries one.
 * Mirror of the server / index.ts helper (copied so this file stays standalone).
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
