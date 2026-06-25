import { createHash } from "node:crypto";
import { canonicalize } from "./canonical";
import { verifyEd25519 } from "./ed25519";
import { verifyInclusion } from "./merkle";
import type { Jwks } from "./types";

/**
 * Offline verification of an MCP tool-definition transparency-log inclusion proof.
 * KEEP IN LOCKSTEP with the server's lib/tool-log/entry.ts. A proof shows that one
 * observed tool-definition state (or signed diff event) is in the log's sealed
 * Merkle tree, whose head was signed by the published tool-log key. No trust in
 * AxioRank: pin the key, verify the proof.
 */

function sha256Hex(input: string): string {
  return createHash("sha256").update(input, "utf8").digest("hex");
}

export interface ToolLogEntry {
  id: string;
  host: string;
  entryType: string;
  fidelity: string;
  source: string;
  toolsHash: string;
  toolHashes: unknown;
  prevToolsHash: string | null;
  diff: unknown;
  observedAt: string;
  entryHash: string;
}

export interface ToolLogSignedTreeHead {
  logId: string;
  seq: number;
  merkleRoot: string;
  treeSize: number;
  prevCheckpointHash: string;
  checkpointHash: string;
  algorithm: "EdDSA";
  treeAlgo: string;
  signedAt: string;
  keyId: string;
  signature: string;
}

export interface ToolLogProof {
  entry: ToolLogEntry;
  leafIndex: number;
  treeSize: number;
  inclusionPath: { dir: "L" | "R"; hash: string }[];
  signedTreeHead: ToolLogSignedTreeHead;
}

export interface ToolLogChecks {
  /** the entry's recomputed leaf hash matches the one in the proof */
  entryHash: boolean;
  /** the inclusion path folds to the signed Merkle root */
  inclusion: boolean;
  /** the signed tree head signature verifies under the pinned key */
  sthSignature: boolean;
}

/** The frozen entry leaf hash (mirror of server lib/tool-log/entry.ts). */
export function toolLogEntryHash(entry: ToolLogEntry): string {
  return sha256Hex(
    canonicalize({
      id: entry.id,
      host: entry.host,
      entryType: entry.entryType,
      fidelity: entry.fidelity,
      source: entry.source,
      toolsHash: entry.toolsHash,
      toolHashes: entry.toolHashes,
      prevToolsHash: entry.prevToolsHash,
      diff: entry.diff ?? null,
      observedAt: entry.observedAt,
    }),
  );
}

/** Verify a tool-log inclusion proof offline against a pinned JWKS. Never throws. */
export function verifyToolLogProof(
  proof: ToolLogProof,
  jwks: Jwks,
): { ok: boolean; checks: ToolLogChecks; reason?: string } {
  const empty: ToolLogChecks = { entryHash: false, inclusion: false, sthSignature: false };
  if (!proof || typeof proof !== "object" || !proof.signedTreeHead || !Array.isArray(proof.inclusionPath)) {
    return { ok: false, checks: empty, reason: "malformed proof" };
  }
  const recomputed = toolLogEntryHash(proof.entry);
  const checks: ToolLogChecks = {
    entryHash: recomputed === proof.entry.entryHash,
    inclusion: verifyInclusion({
      rowHashHex: proof.entry.entryHash,
      proof: proof.inclusionPath,
      expectedRootHex: proof.signedTreeHead.merkleRoot,
    }),
    sthSignature: false,
  };
  const { signature, ...payload } = proof.signedTreeHead;
  const jwk = (jwks.keys ?? []).find((k) => k.kid === payload.keyId);
  checks.sthSignature = jwk ? verifyEd25519(payload, signature, jwk) : false;

  const reason = !checks.entryHash
    ? "entry hash mismatch"
    : !checks.inclusion
      ? "inclusion proof does not fold to the signed root"
      : !checks.sthSignature
        ? "signed tree head signature invalid or key not found"
        : undefined;
  return { ok: reason === undefined, checks, reason };
}
