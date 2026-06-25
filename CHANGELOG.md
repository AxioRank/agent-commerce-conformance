# Changelog

## 0.5.0

Agent Commerce Reputation: verify a portable, signed snapshot of an agent's governed-purchase track record, presented at checkout.

- `verifyReputation(credential, jwks)`: verify an Agent Commerce Reputation credential (a signed `{ inScopePurchases, outOfScopePurchases, firstPurchaseAt, lastPurchaseAt, asOf }` snapshot). Confirms the snapshot is genuinely AxioRank's and recognized; the merchant decides its own trust-tier from the counts. The underlying purchases each still carry their own witnessed Commerce Conformance Seal.
- New types: `ReputationCredential`, `ReputationChecks`. New `REPUTATION_KIND`.
- Still zero runtime dependencies; Node 18+.

## 0.4.0

Agent-commerce conformance: independently verify that an AI agent's purchase stayed within the user/issuer's signed mandate, offline, without trusting any network.

- `verifyCommerceSeal(seal, jwks, { mandate? })`: verify a Commerce Conformance Seal (an Action Passport carrying a signed `commerce` block: amount, currency, merchant, cart hash, mandate hash, and an `inScope` verdict). When you supply the mandate out of band, it additionally confirms the seal references that exact mandate (`mandateBinding`) and that the signed `inScope` verdict is not refuted by re-running the mandate (`inScopeHonest`).
- `evaluateMandate(purchase, mandate)`, `mandateHash(mandate)`, `normalizeMandate(mandate)`: the pure mandate-conformance logic, mirrored byte-for-byte from the server and guarded by shared parity vectors.
- `verifyPassport` now accepts both action seals and commerce seals; `PassportChecks` gains a `commerce` field (null on an action seal).
- New types: `CommerceSeal`, `CommerceSealChecks`, `CommerceMandate`, `CommercePurchase`, `MandateVerdict`, `MandateClause`. New `COMMERCE_SEAL_KIND`.
- Still zero runtime dependencies; Node 18+. Existing receipt/passport verification is unchanged.

## 0.3.1

Removed the Bitcoin anchoring / OpenTimestamps support that 0.3.0 added. The `ots` witness scheme, `verifyOtsWitness`, `checkOts`, and `parseOts` are gone; `verifyWitnessRecord` and `countValidWitnesses` now handle only the Sigstore Rekor and signed-note schemes. Verification of receipts, seals, and provenance is unchanged. 0.3.0 is deprecated; upgrade to 0.3.1.

## 0.3.0

Bitcoin anchoring via OpenTimestamps, the keyless third witness scheme. Superseded and removed in 0.3.1.

- `verifyOtsWitness(record, sth)`: verify an `ots` witness record commits to a signed tree head and report the Bitcoin block it was anchored in (or that it is still pending a block).
- `checkOts(bytes, expectedDigestHex)` and `parseOts(bytes)`: a zero-dependency OpenTimestamps `.ots` reader.
- `verifyWitnessRecord` / `countValidWitnesses` now accept `ots` records (keyless: Bitcoin's proof-of-work is the attestation, so no witness key is pinned).

## 0.1.0

Initial release. Offline verification of AxioRank audit receipts:

- `verifyReceipt(receipt, jwks)`: leaf hash, RFC 6962 inclusion proof, Ed25519 signed tree head, and delegation-provenance token.
- `verifyProvenance(token, jwks)`, `merkleRoot`, `verifyInclusion`, `leafHash`, `canonicalize`.
- `fetchJwks(baseUrl?)` convenience (pin out of band for real independence).
- `audit-verify` CLI.
- Zero runtime dependencies; Node 18+.
