import { type JsonWebKey, createHash, createPublicKey, verify as cryptoVerify } from "node:crypto";
import { canonicalize } from "./canonical";
import { verifyEd25519 } from "./ed25519";
import type { SignedTreeHead, WitnessRecord } from "./types";

/**
 * Offline verification of independent witness co-signatures over a signed tree
 * head (split-view defense). A witness record proves a third party attested that
 * THIS exact head existed, so a forked/rewritten history is detectable by anyone.
 *
 * Two schemes, dispatched on record.witness:
 *   - 'note:*' : a generic signed-note witness. Ed25519 over
 *                canonicalize({ subjectHash, witness, signedAt }) by the pinned key.
 *   - 'rekor'  : Sigstore Rekor. The Signed Entry Timestamp (SET) is an ECDSA
 *                P-256 signature over canonicalize({ body, integratedTime, logID,
 *                logIndex }) by Rekor's pinned key. KEEP IN LOCKSTEP with the
 *                server's witness.ts rekorSetSubject().
 *
 * `subjectHash` (sha256 of the canonical STH) binds every record to one head, so a
 * record can never be replayed against a different STH. `witnessKeys` maps a
 * keyId to its public key material (JWK for note, PEM/SPKI for Rekor).
 */

export interface WitnessKey {
  keyId: string;
  /** Ed25519 JWK (note witnesses) or PEM/SPKI public key (Rekor). */
  publicKey: unknown;
  scheme: "note" | "rekor";
}

/** Hex SHA-256 over the canonical STH payload (signature stripped). */
export function sthSubjectHash(sth: SignedTreeHead): string {
  const { signature: _sig, ...payload } = sth;
  return createHash("sha256").update(canonicalize(payload), "utf8").digest("hex");
}

function verifyNoteWitness(rec: WitnessRecord, key: WitnessKey): boolean {
  const subject = { subjectHash: rec.subjectHash, witness: rec.witness, signedAt: rec.signedAt };
  return verifyEd25519(subject, rec.signature, key.publicKey);
}

function verifyRekorWitness(rec: WitnessRecord, key: WitnessKey): boolean {
  const meta = rec.meta ?? {};
  const body = meta.body;
  const integratedTime = meta.integratedTime;
  const logID = meta.logID;
  const logIndex = meta.logIndex;
  if (typeof body !== "string" || typeof logID !== "string") return false;
  if (typeof integratedTime !== "number" || typeof logIndex !== "number") return false;
  try {
    // The Rekor entry must be ABOUT this head: its hashedrekord artifact hash must
    // equal the STH subject hash. Otherwise a valid SET for a different artifact
    // could be replayed against this record.
    const decoded = JSON.parse(Buffer.from(body, "base64").toString("utf8")) as {
      spec?: { data?: { hash?: { value?: string } } };
    };
    if (decoded.spec?.data?.hash?.value !== rec.subjectHash) return false;

    // The Signed Entry Timestamp: Rekor's ECDSA P-256 signature over the canonical
    // {body, integratedTime, logID, logIndex}. Verified against Rekor's pinned key.
    const subject = canonicalize({ body, integratedTime, logID, logIndex });
    const pub =
      typeof key.publicKey === "string"
        ? createPublicKey(key.publicKey)
        : createPublicKey({ key: key.publicKey as JsonWebKey, format: "jwk" });
    return cryptoVerify(
      "sha256",
      Buffer.from(subject, "utf8"),
      pub,
      Buffer.from(rec.signature, "base64"),
    );
  } catch {
    return false;
  }
}

/**
 * Verify one witness record against this head. A pinned witness key is required
 * for the signed schemes (note / rekor).
 */
export function verifyWitnessRecord(
  rec: WitnessRecord,
  sth: SignedTreeHead,
  key?: WitnessKey,
): boolean {
  if (!key || rec.keyId !== key.keyId) return false;
  // The record must be about THIS head.
  if (rec.subjectHash !== sthSubjectHash(sth)) return false;
  if (rec.witness === "rekor") return verifyRekorWitness(rec, key);
  if (rec.witness.startsWith("note:")) return verifyNoteWitness(rec, key);
  return false;
}

/**
 * Whether a head carries at least `min` valid witness co-signatures from the
 * pinned witness key set. Use this to require external attestation before trusting
 * a head (the watchdog's --require-witnesses N).
 */
export function countValidWitnesses(
  witnesses: WitnessRecord[],
  sth: SignedTreeHead,
  keys: WitnessKey[],
): number {
  const byKid = new Map(keys.map((k) => [k.keyId, k]));
  let n = 0;
  for (const rec of witnesses ?? []) {
    const key = byKid.get(rec.keyId);
    if (key && verifyWitnessRecord(rec, sth, key)) n += 1;
  }
  return n;
}
