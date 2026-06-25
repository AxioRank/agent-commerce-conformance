// Generate src/vectors.json: a real, signed reference receipt + the JWKS to
// verify it. Run ONCE and commit the output (`pnpm gen-vectors`). The private key
// is ephemeral and never persisted - only the public JWK ships in the vectors.
//
// This is an INDEPENDENT implementation of the same RFC 6962 + JCS + Ed25519
// primitives the server uses. All three impls (server, this npm package, the
// Python helper) verify the SAME committed receipt, which guarantees byte-level
// parity: if any impl drifts, its vector test fails.
import {
  createHash,
  createPublicKey,
  generateKeyPairSync,
  sign as cryptoSign,
} from "node:crypto";
import { writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

function canonicalize(value) {
  if (value === null) return "null";
  const t = typeof value;
  if (t === "number" || t === "boolean" || t === "string") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalize).join(",")}]`;
  if (t === "object") {
    const parts = [];
    for (const key of Object.keys(value).sort()) {
      if (value[key] === undefined) continue;
      parts.push(`${JSON.stringify(key)}:${canonicalize(value[key])}`);
    }
    return `{${parts.join(",")}}`;
  }
  return "null";
}

const LEAF = Buffer.from([0x00]);
const NODE = Buffer.from([0x01]);
const sha = (b) => createHash("sha256").update(b).digest();
const leafD = (h) => sha(Buffer.concat([LEAF, Buffer.from(h, "utf8")]));
const nodeD = (l, r) => sha(Buffer.concat([NODE, l, r]));
const split = (n) => {
  let k = 1;
  while (k < n) k <<= 1;
  return k >> 1;
};
const mth = (ls) => {
  if (ls.length === 1) return ls[0];
  const k = split(ls.length);
  return nodeD(mth(ls.slice(0, k)), mth(ls.slice(k)));
};
const path = (m, ls) => {
  if (ls.length <= 1) return [];
  const k = split(ls.length);
  return m < k
    ? [...path(m, ls.slice(0, k)), { dir: "R", hash: mth(ls.slice(k)).toString("hex") }]
    : [...path(m - k, ls.slice(k)), { dir: "L", hash: mth(ls.slice(0, k)).toString("hex") }];
};
const merkleRoot = (hs) => mth(hs.map(leafD)).toString("hex");
const inclusion = (hs, i) => path(i, hs.map(leafD));
const leafHash = (h) => leafD(h).toString("hex");
const thumbprint = (jwk) =>
  createHash("sha256")
    .update(canonicalize({ crv: jwk.crv, kty: jwk.kty, x: jwk.x }))
    .digest("base64url");

const { privateKey, publicKey } = generateKeyPairSync("ed25519");
const publicJwk = publicKey.export({ format: "jwk" });
const kid = thumbprint(publicJwk);
const sign = (payload) =>
  cryptoSign(null, Buffer.from(canonicalize(payload), "utf8"), privateKey).toString("base64url");

// A distinct per-approver key: the human approver signs their own approval
// decision, carried in the operator hop and verifiable offline (use=approver).
const { privateKey: approverPriv, publicKey: approverPub } = generateKeyPairSync("ed25519");
const approverJwk = approverPub.export({ format: "jwk" });
const approverKid = thumbprint(approverJwk);
const signApprover = (payload) =>
  cryptoSign(null, Buffer.from(canonicalize(payload), "utf8"), approverPriv).toString("base64url");

const WS = "11111111-1111-4111-8111-111111111111";
const rowHashes = ["aa", "bb", "cc", "dd", "ee"].map((s) =>
  createHash("sha256").update(`row-${s}`).digest("hex"),
);
const leafIndex = 2;
const root = merkleRoot(rowHashes);

const sthPayload = {
  seq: 1,
  merkleRoot: root,
  treeSize: rowHashes.length,
  prevCheckpointHash: "axiorank:audit:genesis",
  fromTs: "2026-06-08T00:00:00.000Z",
  toTs: "2026-06-08T01:00:00.000Z",
  workspaceId: WS,
  algorithm: "EdDSA",
  merkleVersion: 1,
  treeAlgo: "rfc6962-sha256",
  keyId: kid,
  signedAt: "2026-06-08T02:00:00.000Z",
};
const signedTreeHead = { ...sthPayload, signature: sign(sthPayload) };

const approvalSubject = {
  kind: "axiorank-approval-v1",
  approvalId: "ap-1",
  decision: "allow",
  resolvedBy: "alice@corp",
  workspaceId: WS,
  at: "2026-06-08T01:30:00.000Z",
};
const operatorHop = {
  kind: "operator",
  resolvedBy: "alice@corp",
  approvalId: "ap-1",
  decision: "allow",
  at: "2026-06-08T01:30:00.000Z",
  approverKeyId: approverKid,
  approverSignature: signApprover(approvalSubject),
};

const provPayload = {
  tokenVersion: 2,
  auditLogId: "22222222-2222-4222-8222-222222222222",
  workspaceId: WS,
  authorizedBy: "agent:agent-1",
  authorizationChain: [{ kind: "agent", agentId: "agent-1" }, operatorHop],
  decision: "allow",
  toolName: "github.push",
  matchedPolicyId: "policy-abc",
  taintTags: ["mcp_untrusted"],
  taintBlocked: false,
  taintSourceIds: [],
  createdAt: "2026-06-08T00:45:00.000Z",
  keyId: kid,
  algorithm: "EdDSA",
};
const provenance = { ...provPayload, signature: sign(provPayload) };

const receipt = {
  version: 1,
  auditLogId: provPayload.auditLogId,
  workspaceId: WS,
  rowHash: rowHashes[leafIndex],
  leafHash: leafHash(rowHashes[leafIndex]),
  leafIndex,
  treeSize: rowHashes.length,
  inclusionPath: inclusion(rowHashes, leafIndex),
  signedTreeHead,
  provenance,
};

// A v3 provenance token: the ML flow judge adjudicated an IFC hold on this call
// and released it. Same window/leaf; only the token differs (additive field).
const provV3Payload = {
  ...provPayload,
  tokenVersion: 3,
  auditLogId: "44444444-4444-4444-8444-444444444444",
  toolName: "send_email",
  taintTags: ["inbound_email"],
  taintBlocked: false,
  mlAdjudication: {
    verdict: "benign",
    confidence: 0.93,
    released: true,
    model: "gpt-4.1",
  },
};
const receiptV3 = {
  ...receipt,
  auditLogId: provV3Payload.auditLogId,
  provenance: { ...provV3Payload, signature: sign(provV3Payload) },
};

// ── An Agent Action Passport (0186): a signed envelope embedding the v2 provenance
// token verbatim + a rowHash commitment + a freshness window. Verify with
// verifyPassport(passport, jwks). Mirrors apps/web/lib/audit-integrity/passport.ts.
const passportPayload = {
  passportVersion: 1,
  kind: "axiorank-action-passport-v1",
  auditLogId: provPayload.auditLogId,
  workspaceId: WS,
  agentId: "agent-1",
  toolName: provPayload.toolName,
  decision: provPayload.decision,
  riskScore: 12,
  signalCategories: [],
  rowHash: rowHashes[leafIndex],
  logId: "log-11111111",
  issuedAt: "2026-06-08T00:45:00.000Z",
  expiresAt: "2026-06-08T00:55:00.000Z",
  provenance,
  keyId: kid,
  algorithm: "EdDSA",
};
const passport = { ...passportPayload, signature: sign(passportPayload) };

// ── A Commerce Conformance Seal (0189): an action seal + a `commerce` block proving
// an agent PURCHASE stayed within the user/issuer's signed mandate. Distinct `kind`
// so an action-only verifier rejects it. Verify with verifyCommerceSeal(seal, jwks,
// {mandate}). Independent mirror of apps/web/lib/commerce/mandate.ts hash+evaluate.
const sha256HexC = (s) => createHash("sha256").update(s, "utf8").digest("hex");
function normalizeMandate(m) {
  const out = { version: m.version, currency: m.currency.trim().toUpperCase() };
  if (typeof m.maxTotalAmount === "number") out.maxTotalAmount = m.maxTotalAmount;
  if (typeof m.maxItemAmount === "number") out.maxItemAmount = m.maxItemAmount;
  if (m.merchantAllowlist && m.merchantAllowlist.length)
    out.merchantAllowlist = m.merchantAllowlist.map((s) => s.trim().toLowerCase()).sort();
  if (m.categoryAllowlist && m.categoryAllowlist.length)
    out.categoryAllowlist = m.categoryAllowlist.map((s) => s.trim().toLowerCase()).sort();
  if (m.window && m.window.windows && m.window.windows.length)
    out.window = { windows: m.window.windows, tz: m.window.tz ?? "UTC" };
  return out;
}
const mandateHashC = (m) => sha256HexC(canonicalize(normalizeMandate(m)));

const commerceMandate = {
  version: 1,
  currency: "USD",
  maxTotalAmount: 200,
  maxItemAmount: 150,
  merchantAllowlist: ["shop.example.com", "*.trusted.com"],
  categoryAllowlist: ["books", "5734"],
};
const commerceMandateHash = mandateHashC(commerceMandate);
const cartHash = sha256HexC(canonicalize([40, 80]));

const commerceBlock = {
  sealVersion: 1,
  mandateId: "mandate-1",
  mandateHash: commerceMandateHash,
  amount: 120,
  currency: "USD",
  merchant: "shop.example.com",
  category: "books",
  cartHash,
  inScope: true,
  violatedClause: null,
};
const commerceSealPayload = {
  ...passportPayload,
  kind: "axiorank-commerce-seal-v1",
  commerce: commerceBlock,
};
const commerceSeal = { ...commerceSealPayload, signature: sign(commerceSealPayload) };

// A dishonest seal: claims inScope=true while the total (250) exceeds the cap (200).
// verifyCommerceSeal({mandate}) must REFUTE it (inScopeHonest=false).
const commerceBlockDishonest = { ...commerceBlock, amount: 250 };
const commerceSealDishonestPayload = {
  ...passportPayload,
  kind: "axiorank-commerce-seal-v1",
  commerce: commerceBlockDishonest,
};
const commerceSealDishonest = {
  ...commerceSealDishonestPayload,
  signature: sign(commerceSealDishonestPayload),
};

// ── An Agent Commerce Reputation credential (0190): a signed snapshot of an agent's
// governed-purchase track record, presented at checkout. Verify with
// verifyReputation(cred, jwks). Mirrors apps/web/lib/commerce/reputation.ts.
const reputationClaim = {
  version: 1,
  kind: "axiorank-commerce-reputation-v1",
  workspaceId: WS,
  agentId: "agent-1",
  inScopePurchases: 42,
  outOfScopePurchases: 1,
  firstPurchaseAt: "2026-05-01T00:00:00.000Z",
  lastPurchaseAt: "2026-06-08T00:45:00.000Z",
  asOf: "2026-06-08T02:00:00.000Z",
  keyId: kid,
  algorithm: "EdDSA",
};
const reputation = { ...reputationClaim, signature: sign(reputationClaim) };

// ── A 2-checkpoint chain of v2 self-anchored heads + a note-witness record, for
// the chain-link and witness verifiers. checkpointHash matches the server formula.
const GENESIS = "axiorank:audit:genesis";
const sha256Hex = (s) => createHash("sha256").update(s, "utf8").digest("hex");
const cpHash = (prevHash, batchHash, fromTs, toTs, rowCount) =>
  sha256Hex([prevHash, batchHash, fromTs, toTs, String(rowCount)].join("|"));

function buildHead(seq, prevHash, fromTs, toTs, leafSeed) {
  const leaves = [`${leafSeed}-a`, `${leafSeed}-b`].map((s) => createHash("sha256").update(s).digest("hex"));
  const batch = sha256Hex(leaves.join(""));
  const mRoot = merkleRoot(leaves);
  const checkpointHash = cpHash(prevHash, batch, fromTs, toTs, leaves.length);
  const sthPayload = {
    seq,
    merkleRoot: mRoot,
    treeSize: leaves.length,
    prevCheckpointHash: prevHash,
    checkpointHash, // v2 self-anchor
    fromTs,
    toTs,
    workspaceId: WS,
    algorithm: "EdDSA",
    merkleVersion: 1,
    treeAlgo: "rfc6962-sha256",
    keyId: kid,
    signedAt: `${toTs.slice(0, 19)}Z`,
  };
  return {
    seq,
    signedTreeHead: { ...sthPayload, signature: sign(sthPayload) },
    checkpointHash,
    batchHash: batch,
    prevHash,
    rowCount: leaves.length,
    fromTs,
    toTs,
    purged: false,
    witnesses: [],
  };
}

const head1 = buildHead(1, GENESIS, "2026-06-08T00:00:00.000Z", "2026-06-08T01:00:00.000Z", "w1");
const head2 = buildHead(2, head1.checkpointHash, "2026-06-08T01:00:00.000Z", "2026-06-08T02:00:00.000Z", "w2");

// A generic signed-note witness over head2 (Ed25519 over {subjectHash, witness, signedAt}).
const { privateKey: witPriv, publicKey: witPub } = generateKeyPairSync("ed25519");
const witJwk = witPub.export({ format: "jwk" });
const witKid = thumbprint(witJwk);
const { signature: _ws, ...head2SthPayload } = head2.signedTreeHead;
const subjectHash = sha256Hex(canonicalize(head2SthPayload));
const witSignedAt = "2026-06-08T02:05:00.000Z";
const witnessRecord = {
  witness: "note:test",
  keyId: witKid,
  signedAt: witSignedAt,
  subjectHash,
  signature: cryptoSign(
    null,
    Buffer.from(canonicalize({ subjectHash, witness: "note:test", signedAt: witSignedAt }), "utf8"),
    witPriv,
  ).toString("base64url"),
};
head2.witnesses = [witnessRecord];

// ── A tool-definition transparency-log proof: one entry, sealed into a 1-leaf
// checkpoint, with a domain-separated STH signed by the same log key (use=sth here
// for the vector; production uses a dedicated tool-log key). Mirrors lib/tool-log.
const TOOL_LOG_ID = "axiorank:tool-log:v1";
const tlEntry = {
  id: "33333333-3333-4333-8333-333333333333",
  host: "mcp.example.com",
  entryType: "observation",
  fidelity: "full",
  source: "gateway",
  toolsHash: sha256Hex("tools-state-1"),
  toolHashes: { search: sha256Hex("tool:search") },
  prevToolsHash: null,
  diff: null,
  observedAt: "2026-06-08T00:30:00.000Z",
};
const tlEntryHash = sha256Hex(canonicalize(tlEntry));
const tlEntryWithHash = { ...tlEntry, entryHash: tlEntryHash };
const tlLeaves = [tlEntryHash];
const tlRoot = merkleRoot(tlLeaves);
const tlCheckpointHash = sha256Hex(
  ["axiorank:tool-log:genesis", tlRoot, "1", "1", "1"].join("|"),
);
const tlSthPayload = {
  logId: TOOL_LOG_ID,
  seq: 1,
  merkleRoot: tlRoot,
  treeSize: 1,
  prevCheckpointHash: "axiorank:tool-log:genesis",
  checkpointHash: tlCheckpointHash,
  algorithm: "EdDSA",
  treeAlgo: "rfc6962-sha256",
  signedAt: "2026-06-08T01:00:00.000Z",
  keyId: kid,
};
const toolLogProof = {
  entry: tlEntryWithHash,
  leafIndex: 0,
  treeSize: 1,
  inclusionPath: inclusion(tlLeaves, 0),
  signedTreeHead: { ...tlSthPayload, signature: sign(tlSthPayload) },
};

const vectors = {
  note: "Generated by scripts/gen-vectors.mjs. A real signed v2 receipt with an approver-signed operator hop; verify with verifyReceipt(receipt, jwks).",
  jwks: {
    keys: [
      { ...publicJwk, kid, alg: "EdDSA", use: "sth", status: "active" },
      { ...approverJwk, kid: approverKid, alg: "EdDSA", use: "approver", status: "active" },
    ],
  },
  receipt,
  receiptV3,
  passport,
  commerce: {
    mandate: commerceMandate,
    mandateHash: commerceMandateHash,
    seal: commerceSeal,
    sealDishonest: commerceSealDishonest,
    // evaluateMandate parity: each case is checked identically by server + package.
    cases: [
      {
        purchase: { amount: 120, currency: "USD", merchant: "shop.example.com", category: "books", itemAmounts: [40, 80] },
        expected: { inScope: true, violatedClause: null },
      },
      {
        purchase: { amount: 250, currency: "USD", merchant: "shop.example.com", category: "books" },
        expected: { inScope: false, violatedClause: "maxTotalAmount" },
      },
      {
        purchase: { amount: 10, currency: "EUR", merchant: "shop.example.com", category: "books" },
        expected: { inScope: false, violatedClause: "currency" },
      },
      {
        purchase: { amount: 10, currency: "USD", merchant: "sketchy.io", category: "books" },
        expected: { inScope: false, violatedClause: "merchant" },
      },
    ],
  },
  reputation,
  rowHashes,
  merkleRoot: root,
  leafIndex,
  chain: {
    checkpoints: [head1, head2],
    witnessKey: { keyId: witKid, jwk: witJwk, scheme: "note" },
  },
  toolLog: { proof: toolLogProof },
};

const out = join(dirname(fileURLToPath(import.meta.url)), "..", "src", "vectors.json");
writeFileSync(out, `${JSON.stringify(vectors, null, 2)}\n`);
console.log("wrote", out);
