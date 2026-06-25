import { createHash } from "node:crypto";
import { canonicalize } from "./canonical";

/**
 * Offline commerce-mandate logic: re-run an AP2-style Intent Mandate over a
 * purchase, and recompute the mandate hash a Commerce Conformance Seal commits to.
 * Lets a merchant, issuer, or consumer independently confirm AxioRank's signed
 * `inScope` verdict WITHOUT trusting any network.
 *
 * KEEP IN LOCKSTEP with the server's apps/web/lib/commerce/mandate.ts (mandateHash,
 * normalizeMandate, evaluateMandate) and the time-window helpers it imports from
 * apps/web/lib/policy-context.ts. Copied (not imported) so this package stays
 * dependency-free and independently auditable. Guarded by vectors.json parity tests.
 */

export interface PolicyTimeWindow {
  days?: number[];
  start: string;
  end: string;
}

export interface CommerceMandate {
  version: 1;
  currency: string;
  maxTotalAmount?: number;
  maxItemAmount?: number;
  merchantAllowlist?: string[];
  categoryAllowlist?: string[];
  window?: { windows: PolicyTimeWindow[]; tz?: string };
}

export interface CommercePurchase {
  amount: number;
  currency: string;
  merchant?: string | null;
  category?: string | null;
  itemAmounts?: number[];
  at?: Date;
}

export type MandateClause =
  | "currency"
  | "maxTotalAmount"
  | "maxItemAmount"
  | "merchant"
  | "category"
  | "window";

export interface MandateVerdict {
  inScope: boolean;
  reason: string;
  violatedClause: MandateClause | null;
}

function hhmmToMinutes(value: string): number | null {
  const m = /^(\d{1,2}):(\d{2})$/.exec(value.trim());
  if (!m) return null;
  const h = Number(m[1]);
  const min = Number(m[2]);
  if (h < 0 || h > 23 || min < 0 || min > 59) return null;
  return h * 60 + min;
}

const WEEKDAY_INDEX: Record<string, number> = {
  Sun: 0, Mon: 1, Tue: 2, Wed: 3, Thu: 4, Fri: 5, Sat: 6,
};

function partsInTz(date: Date, tz: string): { minutes: number; day: number } {
  const parts = new Intl.DateTimeFormat("en-US", {
    timeZone: tz,
    hour12: false,
    weekday: "short",
    hour: "2-digit",
    minute: "2-digit",
  }).formatToParts(date);
  const get = (t: string) => parts.find((p) => p.type === t)?.value ?? "";
  const hour = Number(get("hour")) % 24;
  const minute = Number(get("minute"));
  const day = WEEKDAY_INDEX[get("weekday")] ?? 0;
  return { minutes: hour * 60 + minute, day };
}

function inAnyWindow(now: Date, windows: PolicyTimeWindow[], tz = "UTC"): boolean {
  const { minutes, day } = partsInTz(now, tz);
  return windows.some((w) => {
    if (w.days && w.days.length > 0 && !w.days.includes(day)) return false;
    const start = hhmmToMinutes(w.start);
    const end = hhmmToMinutes(w.end);
    if (start === null || end === null) return false;
    return start <= end
      ? minutes >= start && minutes < end
      : minutes >= start || minutes < end;
  });
}

function inAllowlist(allow: string[] | undefined, value: string | null | undefined): boolean {
  if (!allow || allow.length === 0) return true;
  if (!value) return false;
  const v = value.trim().toLowerCase();
  return allow.some((raw) => {
    const pat = raw.trim().toLowerCase();
    if (!pat) return false;
    if (pat.startsWith("*.")) {
      const bare = pat.slice(2);
      return v === bare || v.endsWith(`.${bare}`);
    }
    return v === pat;
  });
}

/** Evaluate a purchase against a mandate (strict; clauses in fixed order). */
export function evaluateMandate(purchase: CommercePurchase, mandate: CommerceMandate): MandateVerdict {
  const ok = (): MandateVerdict => ({ inScope: true, reason: "within mandate", violatedClause: null });
  const fail = (violatedClause: MandateClause, reason: string): MandateVerdict => ({
    inScope: false,
    reason,
    violatedClause,
  });

  if (purchase.currency.trim().toUpperCase() !== mandate.currency.trim().toUpperCase()) {
    return fail("currency", `currency ${purchase.currency} not authorized (mandate: ${mandate.currency})`);
  }
  if (typeof mandate.maxTotalAmount === "number" && purchase.amount > mandate.maxTotalAmount) {
    return fail("maxTotalAmount", `amount ${purchase.amount} exceeds cap ${mandate.maxTotalAmount}`);
  }
  if (typeof mandate.maxItemAmount === "number") {
    const over = (purchase.itemAmounts ?? []).find((a) => a > mandate.maxItemAmount!);
    if (typeof over === "number") {
      return fail("maxItemAmount", `line item ${over} exceeds per-item cap ${mandate.maxItemAmount}`);
    }
  }
  if (!inAllowlist(mandate.merchantAllowlist, purchase.merchant)) {
    return fail("merchant", `merchant ${purchase.merchant ?? "(unknown)"} not in allowlist`);
  }
  if (!inAllowlist(mandate.categoryAllowlist, purchase.category)) {
    return fail("category", `category ${purchase.category ?? "(unknown)"} not in allowlist`);
  }
  if (mandate.window && mandate.window.windows.length > 0) {
    const at = purchase.at ?? new Date();
    if (!inAnyWindow(at, mandate.window.windows, mandate.window.tz ?? "UTC")) {
      return fail("window", "purchase outside the authorized time window");
    }
  }
  return ok();
}

/** The canonical projection hashed by `mandateHash` (omitted fields stay absent). */
export function normalizeMandate(m: CommerceMandate): Record<string, unknown> {
  const out: Record<string, unknown> = {
    version: m.version,
    currency: m.currency.trim().toUpperCase(),
  };
  if (typeof m.maxTotalAmount === "number") out.maxTotalAmount = m.maxTotalAmount;
  if (typeof m.maxItemAmount === "number") out.maxItemAmount = m.maxItemAmount;
  if (m.merchantAllowlist && m.merchantAllowlist.length > 0) {
    out.merchantAllowlist = m.merchantAllowlist.map((s) => s.trim().toLowerCase()).sort();
  }
  if (m.categoryAllowlist && m.categoryAllowlist.length > 0) {
    out.categoryAllowlist = m.categoryAllowlist.map((s) => s.trim().toLowerCase()).sort();
  }
  if (m.window && m.window.windows.length > 0) {
    out.window = { windows: m.window.windows, tz: m.window.tz ?? "UTC" };
  }
  return out;
}

/** Stable SHA-256 over the canonical mandate (binds a seal to the exact mandate). */
export function mandateHash(mandate: CommerceMandate): string {
  return createHash("sha256").update(canonicalize(normalizeMandate(mandate)), "utf8").digest("hex");
}
