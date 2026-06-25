import { type JsonWebKey, createPublicKey, verify as cryptoVerify } from "node:crypto";
import { canonicalize } from "./canonical";

/**
 * Verify a detached Ed25519 signature over the canonical JSON of a payload, given
 * a public JWK. KEEP IN LOCKSTEP with the server's signing.ts verifyObject. Uses
 * node:crypto (Node 18+); returns false on any malformed input, never throws.
 */
export function verifyEd25519(payload: unknown, signatureB64url: string, publicJwk: unknown): boolean {
  try {
    const key = createPublicKey({ key: publicJwk as JsonWebKey, format: "jwk" });
    return cryptoVerify(
      null,
      Buffer.from(canonicalize(payload), "utf8"),
      key,
      Buffer.from(signatureB64url, "base64url"),
    );
  } catch {
    return false;
  }
}
