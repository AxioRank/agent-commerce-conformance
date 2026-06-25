import { createHash } from "node:crypto";

/**
 * RFC 6962 Merkle verification primitives.
 *
 * KEEP IN LOCKSTEP with the server's apps/web/lib/audit-integrity/merkle.ts.
 * Domain-separated hashing (0x00 leaf / 0x01 node) is the RFC 6962 second-preimage
 * defense. Leaves are the row-hash hex STRINGS.
 *
 *   leaf(h)    = SHA256(0x00 ‖ utf8(h))
 *   node(l, r) = SHA256(0x01 ‖ l ‖ r)
 */

const LEAF_PREFIX = Buffer.from([0x00]);
const NODE_PREFIX = Buffer.from([0x01]);

export type ProofDir = "L" | "R";
export interface ProofStep {
  dir: ProofDir;
  hash: string;
}

function sha256(buf: Buffer): Buffer {
  return createHash("sha256").update(buf).digest();
}

function leafDigest(rowHashHex: string): Buffer {
  return sha256(Buffer.concat([LEAF_PREFIX, Buffer.from(rowHashHex, "utf8")]));
}

function nodeDigest(left: Buffer, right: Buffer): Buffer {
  return sha256(Buffer.concat([NODE_PREFIX, left, right]));
}

function splitPoint(n: number): number {
  let k = 1;
  while (k < n) k <<= 1;
  return k >> 1;
}

function mth(leaves: Buffer[]): Buffer {
  const n = leaves.length;
  if (n === 0) return sha256(Buffer.alloc(0));
  if (n === 1) return leaves[0]!;
  const k = splitPoint(n);
  return nodeDigest(mth(leaves.slice(0, k)), mth(leaves.slice(k)));
}

/** The RFC 6962 leaf hash (hex) of a rowHash hex string. */
export function leafHash(rowHashHex: string): string {
  return leafDigest(rowHashHex).toString("hex");
}

/** Merkle root (hex) over an ordered list of rowHash hex strings. */
export function merkleRoot(rowHashes: string[]): string {
  return mth(rowHashes.map(leafDigest)).toString("hex");
}

/** Fold an inclusion proof from a rowHash up to a root and compare. */
export function verifyInclusion(args: {
  rowHashHex: string;
  proof: ProofStep[];
  expectedRootHex: string;
}): boolean {
  let acc = leafDigest(args.rowHashHex);
  for (const step of args.proof) {
    const sibling = Buffer.from(step.hash, "hex");
    if (sibling.length !== 32) return false;
    acc = step.dir === "R" ? nodeDigest(acc, sibling) : nodeDigest(sibling, acc);
  }
  const got = acc.toString("hex");
  if (got.length !== args.expectedRootHex.length) return false;
  let diff = 0;
  for (let i = 0; i < got.length; i++) diff |= got.charCodeAt(i) ^ args.expectedRootHex.charCodeAt(i);
  return diff === 0;
}
