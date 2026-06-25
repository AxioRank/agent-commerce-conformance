#!/usr/bin/env node
import { readFileSync } from "node:fs";
import { fetchJwks, verifyReceipt } from "./index";
import { verifyPassport } from "./passport";
import type { Jwks } from "./types";

/**
 * audit-verify <receipt.json> [--jwks <jwks.json>] [--base-url <url>]
 * audit-verify seal <seal.json> [--jwks <jwks.json>] [--base-url <url>]
 *
 * Verify an AxioRank audit receipt OR an Agent Action Seal offline. Pass --jwks with
 * a key you PINNED out-of-band (the independent path). Without it, the published JWKS
 * is fetched as a convenience (not a trust anchor). Exit 0 = verified, 1 = failed,
 * 2 = usage. (`passport` is accepted as an alias for `seal`.)
 */
async function loadJwks(args: string[]): Promise<Jwks> {
  const jwksIdx = args.indexOf("--jwks");
  const baseIdx = args.indexOf("--base-url");
  if (jwksIdx >= 0 && args[jwksIdx + 1]) {
    return JSON.parse(readFileSync(args[jwksIdx + 1]!, "utf8"));
  }
  return fetchJwks(baseIdx >= 0 ? args[baseIdx + 1] : undefined);
}

const mark = (b: boolean | null) => (b === true ? "✓" : b === false ? "✗" : "·");

async function verifySealFile(file: string, args: string[]): Promise<void> {
  const seal = JSON.parse(readFileSync(file, "utf8"));
  const jwks = await loadJwks(args);
  const result = verifyPassport(seal, jwks);
  console.log(`${mark(result.checks.kind)} seal format`);
  console.log(`${mark(result.checks.signature)} seal signature`);
  console.log(`${mark(result.checks.provenance)} embedded provenance`);
  console.log(`${mark(result.checks.provenanceBinding)} provenance binds to action`);
  console.log(`${mark(result.checks.approver)} human approver signature`);
  console.log(`${result.checks.expired ? "!" : "✓"} freshness (${result.checks.expired ? "expired" : "within window"})`);
  if (result.ok) {
    console.log("\nVERIFIED");
    process.exit(0);
  }
  console.error(`\nFAILED: ${result.reason}`);
  process.exit(1);
}

async function verifyReceiptFile(file: string, args: string[]): Promise<void> {
  const receipt = JSON.parse(readFileSync(file, "utf8"));
  const jwks = await loadJwks(args);
  const result = verifyReceipt(receipt, jwks);
  console.log(`${mark(result.checks.leaf)} leaf hash`);
  console.log(`${mark(result.checks.inclusion)} inclusion proof`);
  console.log(`${mark(result.checks.sthSignature)} signed tree head`);
  console.log(`${mark(result.checks.provenance)} delegation provenance`);
  console.log(`${mark(result.checks.approver)} human approver signature`);
  if (result.ok) {
    console.log("\nVERIFIED");
    process.exit(0);
  }
  console.error(`\nFAILED: ${result.reason}`);
  process.exit(1);
}

async function main(): Promise<void> {
  const args = process.argv.slice(2);
  if (args[0] === "seal" || args[0] === "passport") {
    const file = args.slice(1).find((a) => !a.startsWith("--"));
    if (!file) {
      console.error("usage: audit-verify seal <seal.json> [--jwks <jwks.json>] [--base-url <url>]");
      process.exit(2);
    }
    await verifySealFile(file, args);
    return;
  }
  const receiptPath = args.find((a) => !a.startsWith("--"));
  if (!receiptPath) {
    console.error(
      "usage: audit-verify <receipt.json> [--jwks <jwks.json>] [--base-url <url>]\n" +
        "       audit-verify seal <seal.json> [--jwks <jwks.json>] [--base-url <url>]",
    );
    process.exit(2);
  }
  await verifyReceiptFile(receiptPath, args);
}

main().catch((err) => {
  console.error(err instanceof Error ? err.message : err);
  process.exit(2);
});
