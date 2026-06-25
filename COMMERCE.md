# Agent Commerce Conformance Seal, v1

An open, independently-verifiable proof that one AI-agent purchase stayed within the
user's signed spending mandate. This document specifies the wire format and the
verification algorithm so anyone, a merchant, an issuer, a buyer, or a competing
implementation, can verify a seal with no trust in AxioRank.

`@axiorank/audit-verify` is the reference implementation (MIT, zero dependencies):
`verifyCommerceSeal()`, `verifyReputation()`, `evaluateMandate()`, `mandateHash()`.

## Why this exists

The front half of agentic commerce is solved: the mandate (Google AP2, Mastercard
Verifiable Intent), the agent's identity (Visa Trusted Agent Protocol), and the
checkout (OpenAI/Stripe ACP). None of them prove the resulting purchase actually
stayed inside the mandate. The Commerce Conformance Seal is that proof, sealed into a
witness-co-signed transparency log so no party can equivocate about what an agent
bought. AxioRank consumes the mandate; it does not issue it.

## The mandate (input)

A mandate is the AP2-style Intent Mandate expressed as conformance rules. Canonical
JSON (RFC 8785 / JCS), hashed with SHA-256 to produce `mandateHash`:

```json
{
  "version": 1,
  "currency": "USD",
  "maxTotalAmount": 200,
  "maxItemAmount": 150,
  "merchantAllowlist": ["shop.example.com", "*.trusted.com"],
  "categoryAllowlist": ["books", "5734"],
  "window": { "windows": [{ "start": "09:00", "end": "17:00" }], "tz": "UTC" }
}
```

All fields except `version` and `currency` are optional. `mandateHash` is computed
over a normalized projection (currency upper-cased, allowlists lower-cased + sorted,
empty fields omitted) so cosmetic differences never change the hash.

## The Commerce Conformance Seal (wire format)

An Action Seal (`kind: "axiorank-action-passport-v1"`) carrying a `commerce` block and
the domain tag `kind: "axiorank-commerce-seal-v1"`. The outer Ed25519 signature covers
the whole payload, including `commerce`:

```jsonc
{
  "passportVersion": 1,
  "kind": "axiorank-commerce-seal-v1",
  "auditLogId": "…", "workspaceId": "…", "agentId": "…",
  "toolName": "stripe.create_order", "decision": "allow", "riskScore": 4,
  "rowHash": "…", "logId": "…", "issuedAt": "…", "expiresAt": "…",
  "provenance": { /* signed provenance token, verbatim */ },
  "commerce": {
    "sealVersion": 1,
    "mandateId": "…",
    "mandateHash": "<sha256 of canonical mandate>",
    "amount": 120, "currency": "USD",
    "merchant": "shop.example.com", "category": "books",
    "cartHash": "<sha256 of canonical line-item amounts | null>",
    "inScope": true, "violatedClause": null
  },
  "keyId": "<RFC 7638 thumbprint>", "algorithm": "EdDSA", "signature": "<base64url>"
}
```

## Verification algorithm

1. Recognize `kind` + `passportVersion`. A commerce seal MUST carry
   `kind === "axiorank-commerce-seal-v1"`; an action-only verifier rejects it.
2. Verify the outer Ed25519 signature over `canonicalize(payload-without-signature)`
   against the published JWK (`keyId`). Pin the key out of band.
3. Verify the embedded provenance token signature and that it binds to the envelope
   (same auditLogId, workspaceId, decision, toolName).
4. Confirm the `commerce` block is well-formed (`mandateId`, `mandateHash`, `amount`,
   `currency`, `inScope`).
5. When the verifier holds the mandate out of band:
   - `mandateBinding`: `mandateHash(mandate) === commerce.mandateHash`.
   - `inScopeHonest`: re-run `evaluateMandate` over the seal's purchase fields; a seal
     claiming `inScope: true` while a seal-derivable clause fails is refuted. This is
     refute-only: per-item caps need the cart (bound by `cartHash`), so a true verdict
     is never silently flipped.

Witness co-signing (the equivocation defense) is verified separately via
`countValidWitnesses` once the audit window seals; the inline seal upgrades to a full
Merkle inclusion receipt bound by the same `rowHash` (`verifyReceipt`).

## Agent Commerce Reputation, v1

A signed snapshot of an agent's governed-purchase track record, presentable at
checkout. `kind: "axiorank-commerce-reputation-v1"`. Verify with `verifyReputation`:

```json
{
  "version": 1, "kind": "axiorank-commerce-reputation-v1",
  "workspaceId": "…", "agentId": "…",
  "inScopePurchases": 42, "outOfScopePurchases": 1,
  "firstPurchaseAt": "…", "lastPurchaseAt": "…", "asOf": "…",
  "keyId": "…", "algorithm": "EdDSA", "signature": "<base64url>"
}
```

The credential is a signed summary; each underlying purchase still carries its own
witnessed Commerce Conformance Seal. The merchant decides its own trust-tier from the
counts.

## Test vectors

`src/vectors.json` ships signed reference fixtures (a valid seal, a dishonest seal that
claims in-scope while over the cap, mandate-evaluation cases, and a reputation
credential). Both the npm package and the AxioRank server verify the same fixtures, so
any third implementation can prove byte-level parity against them.
