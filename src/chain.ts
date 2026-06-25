import { createHash } from "node:crypto";
import { verifyEd25519 } from "./ed25519";
import type { ChainLinkResult, Jwks, PublicCheckpoint, SignedTreeHead } from "./types";

/**
 * Append-only chain verification for the public checkpoint series. AxioRank's log
 * is a chain of per-window Merkle trees: each hourly checkpoint has its own root,
 * and continuity comes from the checkpoint-hash chain (not one growing tree). So
 * "consistency between successive heads" means: each STH signature is valid, the
 * sequence is contiguous, windows abut, and each head's signed back-pointer equals
 * the previous head's own (signed, on v2) checkpoint hash.
 *
 * KEEP IN LOCKSTEP with apps/web/lib/audit-integrity/checkpoint.ts checkpointHash().
 */

function sha256Hex(input: string): string {
  return createHash("sha256").update(input, "utf8").digest("hex");
}

/** Re-implementation of the server's frozen checkpoint-hash formula. */
export function checkpointHash(input: {
  prevHash: string;
  batchHash: string;
  fromTs: string;
  toTs: string;
  rowCount: number;
}): string {
  return sha256Hex(
    [input.prevHash, input.batchHash, input.fromTs, input.toTs, String(input.rowCount)].join("|"),
  );
}

function keyByKid(jwks: Jwks): Map<string, unknown> {
  const m = new Map<string, unknown>();
  for (const k of jwks.keys ?? []) {
    if (typeof k.kid === "string") m.set(k.kid, k);
  }
  return m;
}

/** Verify a single signed tree head's Ed25519 signature against the pinned JWKS. */
export function verifySth(sth: SignedTreeHead, jwks: Jwks): boolean {
  if (!sth || typeof sth !== "object") return false;
  const { signature, ...payload } = sth;
  const jwk = keyByKid(jwks).get(payload.keyId);
  return jwk ? verifyEd25519(payload, signature, jwk) : false;
}

/**
 * Verify one head is the legitimate successor of the previous. Both STH signatures
 * must verify; the recomputed checkpoint hash must match what the previous head
 * served; the next head's signed prevCheckpointHash must equal it; sequence must be
 * contiguous and windows must abut. On a v2 head, the head's own signed
 * checkpointHash is also cross-checked (self-anchored, no equivocation window).
 */
export function verifyChainLink(
  prev: PublicCheckpoint,
  next: PublicCheckpoint,
  jwks: Jwks,
): ChainLinkResult {
  if (!prev.signedTreeHead || !next.signedTreeHead) {
    return { ok: false, reason: "missing signed tree head (legacy checkpoint)" };
  }
  if (!verifySth(prev.signedTreeHead, jwks)) return { ok: false, reason: "prev STH signature invalid" };
  if (!verifySth(next.signedTreeHead, jwks)) return { ok: false, reason: "next STH signature invalid" };

  if (next.seq !== prev.seq + 1) return { ok: false, reason: "non-contiguous sequence" };
  if (next.fromTs !== prev.toTs) return { ok: false, reason: "windows do not abut" };

  const prevComputed = checkpointHash({
    prevHash: prev.prevHash,
    batchHash: prev.batchHash,
    fromTs: prev.fromTs,
    toTs: prev.toTs,
    rowCount: prev.rowCount,
  });
  if (prevComputed !== prev.checkpointHash) {
    return { ok: false, reason: "prev checkpoint hash does not recompute" };
  }
  // On a self-anchored (v2) head, its own checkpoint hash is signed: confirm the
  // served value matches the signed one (closes the equivocation window). Check
  // both heads so a forked outer checkpointHash on either is caught here.
  if (prev.signedTreeHead.checkpointHash && prev.signedTreeHead.checkpointHash !== prev.checkpointHash) {
    return { ok: false, reason: "prev signed checkpoint hash mismatch" };
  }
  if (next.signedTreeHead.checkpointHash && next.signedTreeHead.checkpointHash !== next.checkpointHash) {
    return { ok: false, reason: "next signed checkpoint hash mismatch" };
  }
  if (next.signedTreeHead.prevCheckpointHash !== prev.checkpointHash) {
    return { ok: false, reason: "broken chain link (prev hash mismatch)" };
  }
  return { ok: true };
}

/**
 * Verify a contiguous run of checkpoints, anchored on `pinned` if given (the head
 * a monitor previously verified and stored). Returns the first failure or ok.
 */
export function verifyChain(
  checkpoints: PublicCheckpoint[],
  jwks: Jwks,
  pinned?: PublicCheckpoint,
): ChainLinkResult {
  const chain = pinned ? [pinned, ...checkpoints] : checkpoints;
  for (let i = 1; i < chain.length; i++) {
    const r = verifyChainLink(chain[i - 1]!, chain[i]!, jwks);
    if (!r.ok) return { ok: false, reason: `seq ${chain[i]!.seq}: ${r.reason}` };
  }
  // A lone checkpoint with no predecessor still needs its own STH to verify.
  if (chain.length === 1 && chain[0]!.signedTreeHead && !verifySth(chain[0]!.signedTreeHead, jwks)) {
    return { ok: false, reason: `seq ${chain[0]!.seq}: STH signature invalid` };
  }
  return { ok: true };
}
