/**
 * JCS-style canonical JSON (RFC 8785): recursively key-sorted, whitespace-free.
 *
 * KEEP IN LOCKSTEP with the server's apps/web/lib/protocols/jws.ts `canonicalize`.
 * The audit log signs `canonicalize(payload)`; if this diverges by a single byte,
 * every receipt fails to verify. Copied (not imported) so this package stays
 * dependency-free and independently auditable.
 */
export function canonicalize(value: unknown): string {
  if (value === null) return "null";
  const t = typeof value;
  if (t === "number" || t === "boolean" || t === "string") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map(canonicalize).join(",")}]`;
  }
  if (t === "object") {
    const obj = value as Record<string, unknown>;
    const parts: string[] = [];
    for (const key of Object.keys(obj).sort()) {
      const v = obj[key];
      if (v === undefined) continue;
      parts.push(`${JSON.stringify(key)}:${canonicalize(v)}`);
    }
    return `{${parts.join(",")}}`;
  }
  return "null";
}
