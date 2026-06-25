import { verifyEd25519 } from "./ed25519";
import type { Jwks, ReputationChecks, ReputationCredential } from "./types";

/**
 * Offline verification of an Agent Commerce Reputation credential - a signed
 * snapshot of an agent's governed-purchase track record ("N in-scope purchases, M
 * out of scope, since <date>"), presented at checkout. KEEP IN LOCKSTEP with the
 * server's apps/web/lib/commerce/reputation.ts verifyReputationOffline. No trust in
 * AxioRank: pin the published JWKS and verify. Confirms the snapshot is genuine and
 * recognized; the merchant decides its own trust-tier from the counts.
 */

export const REPUTATION_KIND = "axiorank-commerce-reputation-v1";

export function verifyReputation(
  credential: ReputationCredential,
  jwks: Jwks,
): { ok: boolean; checks: ReputationChecks; reason?: string } {
  const empty: ReputationChecks = { kind: false, signature: false };
  if (!credential || typeof credential !== "object" || typeof credential.signature !== "string") {
    return { ok: false, checks: empty, reason: "malformed reputation credential" };
  }
  const kind = credential.kind === REPUTATION_KIND && credential.version === 1;

  const byKid = new Map<string, unknown>();
  for (const k of jwks.keys ?? []) {
    if (typeof k.kid === "string") byKid.set(k.kid, k);
  }
  const { signature, ...claim } = credential;
  const jwk = byKid.get(claim.keyId);
  const signatureOk = kind && jwk ? verifyEd25519(claim, signature, jwk) : false;

  const checks: ReputationChecks = { kind, signature: signatureOk };
  const reason = !kind
    ? "unrecognized reputation kind or version"
    : !signatureOk
      ? "reputation signature invalid or key not found"
      : undefined;
  return { ok: reason === undefined, checks, reason };
}
