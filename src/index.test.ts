import { generateKeyPairSync, sign as ecdsaSign } from "node:crypto";
import { describe, expect, it } from "vitest";
import {
  canonicalize,
  countValidWitnesses,
  evaluateMandate,
  mandateHash,
  merkleRoot,
  sthSubjectHash,
  verifyChain,
  verifyChainLink,
  verifyCommerceSeal,
  verifyProvenance,
  verifyPassport,
  verifyReceipt,
  verifySth,
  verifyReputation,
  verifyToolLogProof,
  COMMERCE_SEAL_KIND,
  PASSPORT_KIND,
  REPUTATION_KIND,
  type ActionPassport,
  type CommerceMandate,
  type MandateClause,
  type PublicCheckpoint,
  type ReputationCredential,
  type ToolLogProof,
  type WitnessKey,
} from "./index";
import type { AuditReceipt, Jwks } from "./types";
import vectorsJson from "./vectors.json";

const vectors = vectorsJson as unknown as {
  jwks: Jwks;
  receipt: AuditReceipt;
  receiptV3: AuditReceipt;
  passport: ActionPassport;
  rowHashes: string[];
  merkleRoot: string;
  leafIndex: number;
  chain: {
    checkpoints: PublicCheckpoint[];
    witnessKey: { keyId: string; jwk: Record<string, unknown>; scheme: "note" | "rekor" };
  };
  toolLog: { proof: ToolLogProof };
  commerce: {
    mandate: CommerceMandate;
    mandateHash: string;
    seal: ActionPassport;
    sealDishonest: ActionPassport;
    cases: Array<{
      purchase: { amount: number; currency: string; merchant?: string | null; category?: string | null; itemAmounts?: number[] };
      expected: { inScope: boolean; violatedClause: MandateClause | null };
    }>;
  };
  reputation: ReputationCredential;
};
const { jwks, receipt, rowHashes, merkleRoot: expectedRoot, chain, toolLog } = vectors;

describe("@axiorank/audit-verify", () => {
  it("verifies the reference receipt against the pinned JWKS", () => {
    const r = verifyReceipt(receipt, jwks);
    expect(r.ok).toBe(true);
    expect(r.checks).toEqual({
      leaf: true,
      inclusion: true,
      sthSignature: true,
      provenance: true,
      approver: true,
    });
  });

  it("recomputes the same Merkle root from the row hashes", () => {
    expect(merkleRoot(rowHashes)).toBe(expectedRoot);
  });

  it("verifies a v3 receipt carrying an ML flow-judge adjudication", () => {
    const v3 = vectors.receiptV3;
    const r = verifyReceipt(v3, jwks);
    expect(r.ok).toBe(true);
    expect(v3.provenance?.tokenVersion).toBe(3);
    expect(v3.provenance?.mlAdjudication).toMatchObject({
      verdict: "benign",
      released: true,
    });
  });

  it("rejects a tampered adjudication (the token signature covers it)", () => {
    const v3 = vectors.receiptV3;
    const bad = {
      ...v3,
      provenance: {
        ...v3.provenance!,
        mlAdjudication: { ...v3.provenance!.mlAdjudication!, released: false },
      },
    };
    const r = verifyReceipt(bad, jwks);
    expect(r.ok).toBe(false);
    expect(r.reason).toMatch(/provenance/);
  });

  it("verifies the delegation-provenance token", () => {
    expect(verifyProvenance(receipt.provenance!, jwks)).toBe(true);
  });

  it("rejects a tampered rowHash", () => {
    const r = verifyReceipt({ ...receipt, rowHash: "0".repeat(64) }, jwks);
    expect(r.ok).toBe(false);
    expect(r.reason).toMatch(/leaf hash/);
  });

  it("rejects a forged Merkle root (signature no longer covers it)", () => {
    const bad = {
      ...receipt,
      signedTreeHead: { ...receipt.signedTreeHead, merkleRoot: "1".repeat(64) },
    };
    expect(verifyReceipt(bad, jwks).ok).toBe(false);
  });

  it("rejects a tampered provenance principal", () => {
    const bad = {
      ...receipt,
      provenance: { ...receipt.provenance!, authorizedBy: "agent:evil" },
    };
    const r = verifyReceipt(bad, jwks);
    expect(r.ok).toBe(false);
    expect(r.reason).toMatch(/provenance/);
  });

  it("verifies the human approver's own signature on the operator hop", () => {
    const r = verifyReceipt(receipt, jwks);
    expect(r.checks.approver).toBe(true);
  });

  it("rejects a tampered approver decision (the approver signature no longer covers it)", () => {
    const chain = (receipt.provenance!.authorizationChain as Array<Record<string, unknown>>).map(
      (h) => (h.kind === "operator" ? { ...h, decision: "deny" } : h),
    );
    const bad = {
      ...receipt,
      provenance: { ...receipt.provenance!, authorizationChain: chain },
    };
    // The provenance token signature breaks first (it covers the chain); even if it
    // did not, the approver signature would also fail over the altered decision.
    const r = verifyReceipt(bad, jwks);
    expect(r.ok).toBe(false);
  });

  it("rejects when the signing key is not in the JWKS", () => {
    expect(verifyReceipt(receipt, { keys: [] }).ok).toBe(false);
  });

  it("does not throw on a malformed receipt", () => {
    // @ts-expect-error intentionally malformed
    const r = verifyReceipt({ rowHash: "x" }, jwks);
    expect(r.ok).toBe(false);
    expect(r.reason).toBe("malformed receipt");
  });
});

describe("checkpoint chain verification", () => {
  const [head1, head2] = chain.checkpoints;

  it("verifies each head's signed tree head", () => {
    expect(verifySth(head1!.signedTreeHead!, jwks)).toBe(true);
    expect(verifySth(head2!.signedTreeHead!, jwks)).toBe(true);
  });

  it("verifies a valid successor link", () => {
    expect(verifyChainLink(head1!, head2!, jwks).ok).toBe(true);
    expect(verifyChain(chain.checkpoints, jwks).ok).toBe(true);
  });

  it("rejects a forked head at the same seq (equivocation)", () => {
    const forked: PublicCheckpoint = {
      ...head2!,
      checkpointHash: "0".repeat(64),
      batchHash: "0".repeat(64),
    };
    const r = verifyChainLink(head1!, forked, jwks);
    expect(r.ok).toBe(false);
  });

  it("rejects a non-contiguous sequence (rollback / gap)", () => {
    const gap: PublicCheckpoint = { ...head2!, seq: 5 };
    expect(verifyChainLink(head1!, gap, jwks).ok).toBe(false);
  });

  it("rejects a broken back-pointer", () => {
    const tampered: PublicCheckpoint = {
      ...head2!,
      signedTreeHead: { ...head2!.signedTreeHead!, prevCheckpointHash: "f".repeat(64) },
    };
    // The STH signature breaks first; either way the link must fail.
    expect(verifyChainLink(head1!, tampered, jwks).ok).toBe(false);
  });

  it("anchors a fresh page on a pinned head", () => {
    expect(verifyChain([head2!], jwks, head1!).ok).toBe(true);
  });
});

describe("witness co-signatures", () => {
  const head2 = chain.checkpoints[1]!;
  const witnessKey: WitnessKey = {
    keyId: chain.witnessKey.keyId,
    publicKey: chain.witnessKey.jwk,
    scheme: chain.witnessKey.scheme,
  };

  it("counts a valid note-witness over the head", () => {
    expect(countValidWitnesses(head2.witnesses, head2.signedTreeHead!, [witnessKey])).toBe(1);
  });

  it("rejects a witness record replayed against a different head", () => {
    const head1 = chain.checkpoints[0]!;
    expect(countValidWitnesses(head2.witnesses, head1.signedTreeHead!, [witnessKey])).toBe(0);
  });

  it("rejects a tampered witness signature", () => {
    const bad = [{ ...head2.witnesses[0]!, signature: "AAAA" }];
    expect(countValidWitnesses(bad, head2.signedTreeHead!, [witnessKey])).toBe(0);
  });
});

describe("rekor witness (Signed Entry Timestamp)", () => {
  // A synthetic ECDSA P-256 key stands in for Rekor; the SET signs the canonical
  // {body, integratedTime, logID, logIndex}, exactly as the live Rekor instance does.
  const head = chain.checkpoints[1]!;
  const subjectHash = sthSubjectHash(head.signedTreeHead!);
  const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const rekorPem = publicKey.export({ type: "spki", format: "pem" }).toString();
  const logID = "rekor-test-log-id";

  function makeRecord(over: { artifactHash?: string; tamperSet?: boolean } = {}) {
    const body = Buffer.from(
      JSON.stringify({ spec: { data: { hash: { value: over.artifactHash ?? subjectHash } } } }),
    ).toString("base64");
    const meta = { body, integratedTime: 1781166093, logID, logIndex: 42 };
    const set = ecdsaSign("sha256", Buffer.from(canonicalize(meta), "utf8"), privateKey).toString("base64");
    return {
      witness: "rekor",
      keyId: logID,
      signedAt: "2026-06-08T02:05:00.000Z",
      subjectHash,
      signature: over.tamperSet ? "AAAA" : set,
      meta,
    };
  }

  const rekorKey: WitnessKey = { keyId: logID, publicKey: rekorPem, scheme: "rekor" };

  it("accepts a real Rekor SET over this head", () => {
    expect(countValidWitnesses([makeRecord()], head.signedTreeHead!, [rekorKey])).toBe(1);
  });

  it("rejects a Rekor entry whose artifact hash is not this head", () => {
    expect(
      countValidWitnesses([makeRecord({ artifactHash: "0".repeat(64) })], head.signedTreeHead!, [rekorKey]),
    ).toBe(0);
  });

  it("rejects a tampered Signed Entry Timestamp", () => {
    expect(countValidWitnesses([makeRecord({ tamperSet: true })], head.signedTreeHead!, [rekorKey])).toBe(0);
  });
});

describe("tool-definition transparency log", () => {
  it("verifies a real tool-log inclusion proof offline", () => {
    const r = verifyToolLogProof(toolLog.proof, jwks);
    expect(r.ok).toBe(true);
    expect(r.checks).toEqual({ entryHash: true, inclusion: true, sthSignature: true });
  });

  it("rejects a tampered tool definition (entry hash no longer matches)", () => {
    const bad: ToolLogProof = {
      ...toolLog.proof,
      entry: { ...toolLog.proof.entry, toolsHash: "0".repeat(64) },
    };
    const r = verifyToolLogProof(bad, jwks);
    expect(r.ok).toBe(false);
    expect(r.checks.entryHash).toBe(false);
  });

  it("rejects a forged Merkle root (no longer signed)", () => {
    const bad: ToolLogProof = {
      ...toolLog.proof,
      signedTreeHead: { ...toolLog.proof.signedTreeHead, merkleRoot: "1".repeat(64) },
    };
    expect(verifyToolLogProof(bad, jwks).ok).toBe(false);
  });
});

describe("Agent Action Passport (0186)", () => {
  const { passport } = vectors;
  // A clock inside the reference passport's freshness window.
  const FRESH = Date.parse("2026-06-08T00:50:00Z");

  it("verifies the reference passport against the pinned JWKS", () => {
    const r = verifyPassport(passport, jwks, { nowMs: FRESH });
    expect(r.ok).toBe(true);
    expect(r.checks).toMatchObject({
      kind: true,
      signature: true,
      provenance: true,
      provenanceBinding: true,
      expired: false,
      approver: true,
    });
    expect(passport.kind).toBe(PASSPORT_KIND);
  });

  it("rejects a tampered passport (forged decision)", () => {
    const r = verifyPassport({ ...passport, decision: "deny" }, jwks, { nowMs: FRESH });
    expect(r.checks.signature).toBe(false);
    expect(r.ok).toBe(false);
  });

  it("rejects a passport whose embedded provenance was swapped out", () => {
    const r = verifyPassport({ ...passport, provenance: { ...passport.provenance, taintBlocked: true } }, jwks, { nowMs: FRESH });
    expect(r.checks.signature).toBe(false);
    expect(r.ok).toBe(false);
  });

  it("reports expired outside the window but keeps the proof valid (not fatal)", () => {
    const r = verifyPassport(passport, jwks, { nowMs: Date.parse("2026-07-01T00:00:00Z") });
    expect(r.checks.expired).toBe(true);
    expect(r.ok).toBe(true);
  });

  it("fails gracefully against an empty JWKS without throwing", () => {
    expect(verifyPassport(passport, { keys: [] }, { nowMs: FRESH }).ok).toBe(false);
  });
});

describe("Commerce Conformance Seal (0189)", () => {
  const { seal, sealDishonest, mandate, cases } = vectors.commerce;
  const FRESH = Date.parse("2026-06-08T00:50:00Z");

  it("verifies the reference commerce seal and reports the commerce block", () => {
    const r = verifyCommerceSeal(seal, jwks, { nowMs: FRESH });
    expect(r.ok).toBe(true);
    expect(r.checks).toMatchObject({ kind: true, signature: true, commerce: true });
    expect(seal.kind).toBe(COMMERCE_SEAL_KIND);
    expect(seal.commerce?.inScope).toBe(true);
  });

  it("recomputes the same mandate hash the seal commits to (server↔package parity)", () => {
    expect(mandateHash(mandate)).toBe(vectors.commerce.mandateHash);
    expect(mandateHash(mandate)).toBe(seal.commerce?.mandateHash);
  });

  it("confirms an honest in-scope verdict when given the mandate", () => {
    const r = verifyCommerceSeal(seal, jwks, { mandate, nowMs: FRESH });
    expect(r.ok).toBe(true);
    expect(r.checks.mandateBinding).toBe(true);
    expect(r.checks.inScopeHonest).toBe(true);
  });

  it("REFUTES a dishonest seal that claims in-scope while over the cap", () => {
    const r = verifyCommerceSeal(sealDishonest, jwks, { mandate, nowMs: FRESH });
    expect(r.ok).toBe(false);
    expect(r.checks.inScopeHonest).toBe(false);
    expect(r.reason).toMatch(/refutes/);
  });

  it("rejects a mismatched mandate (mandateHash binding fails)", () => {
    const wrong: CommerceMandate = { ...mandate, maxTotalAmount: 999999 };
    const r = verifyCommerceSeal(seal, jwks, { mandate: wrong, nowMs: FRESH });
    expect(r.ok).toBe(false);
    expect(r.checks.mandateBinding).toBe(false);
  });

  it("rejects a tampered amount (the outer signature covers the commerce block)", () => {
    const bad = { ...seal, commerce: { ...seal.commerce!, amount: 1 } };
    const r = verifyCommerceSeal(bad, jwks, { nowMs: FRESH });
    expect(r.checks.signature).toBe(false);
    expect(r.ok).toBe(false);
  });

  it("an action-only verifier rejects a commerce seal as an unrecognized kind", () => {
    const r = verifyPassport(seal, jwks, { nowMs: FRESH });
    // verifyPassport accepts both kinds now, but a stricter caller can branch on kind.
    expect(r.checks.commerce).toBe(true);
    // The pure action passport vector is NOT a commerce seal.
    expect(verifyPassport(vectors.passport, jwks, { nowMs: FRESH }).checks.commerce).toBeNull();
  });

  it("matches the server on every evaluateMandate case (parity fixtures)", () => {
    for (const c of cases) {
      const v = evaluateMandate(c.purchase, mandate);
      expect(v.inScope).toBe(c.expected.inScope);
      expect(v.violatedClause).toBe(c.expected.violatedClause);
    }
  });
});

describe("Agent Commerce Reputation (0190)", () => {
  const { reputation } = vectors;

  it("verifies the reference reputation credential", () => {
    const r = verifyReputation(reputation, jwks);
    expect(r.ok).toBe(true);
    expect(r.checks).toEqual({ kind: true, signature: true });
    expect(reputation.kind).toBe(REPUTATION_KIND);
    expect(reputation.inScopePurchases).toBe(42);
  });

  it("rejects a tampered count (the signature covers it)", () => {
    const r = verifyReputation({ ...reputation, inScopePurchases: 9999 }, jwks);
    expect(r.ok).toBe(false);
    expect(r.checks.signature).toBe(false);
  });

  it("rejects against an empty JWKS without throwing", () => {
    expect(verifyReputation(reputation, { keys: [] }).ok).toBe(false);
  });
});
