// `recover solana --keypair <file|base58-string> [--out <keypair.json>]`
//
// Solana keypair IMPORT — NOT a crack target (task-h H5). A Solana keypair is
// a plaintext 64-byte ed25519 secret (32-byte seed || 32-byte public key);
// there is no password to recover. This command parses the common export
// shapes, validates the keypair, and emits:
//   - the base58 private key (Phantom "Show Private Key" import format) —
//     TERMINAL ONLY via reportSecret (guide §8.4), and
//   - the base58 address (public key) — safe to log, plus
//   - optionally a re-emitted keypair.json (solana-keygen format) via --out.
//
// Accepted keypair sources:
//   1. A file path: keypair.json (JSON array of 64 numbers — the Solana CLI /
//      Phantom export), a base64-encoded 64-byte secret (Uint8Array
//      serialization), or a base58-encoded 64-byte secret.
//   2. A literal base58 string (Phantom "Show Private Key" export).
//   3. A literal base64 string.
//
// Validation: the last 32 bytes must equal the ed25519 public key derived from
// the first 32 (seed) via @cosmjs/crypto — a wrong/garbled keypair is rejected
// instead of silently emitted.
//
// OFFLINE ONLY. No network access.

import { Command } from "commander";
import { readFileSync, existsSync, writeFileSync } from "node:fs";
import { Ed25519 } from "@cosmjs/crypto";

import { green, red, gray } from "../colors.js";
import { buildContextFromCommand } from "../context.js";
import { base58Encode, base58Decode } from "../../utils/base58.js";

import type { CliContext } from "../context.js";

/** The parsed + validated 64-byte Solana secret key. */
export interface SolanaKeypair {
  /** 32-byte ed25519 seed. */
  seed: Buffer;
  /** 32-byte ed25519 public key. */
  pubkey: Buffer;
  /** Which input shape was accepted (for logs — non-sensitive). */
  sourceFormat: "json-array" | "base64" | "base58";
}

/** Parse a JSON array of 64 numbers (solana-keygen / Phantom keypair.json). */
function parseJsonArray(text: string): Buffer | null {
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    return null;
  }
  if (!Array.isArray(parsed) || parsed.length !== 64) return null;
  if (!parsed.every((n) => typeof n === "number" && Number.isInteger(n) && n >= 0 && n <= 255)) {
    return null;
  }
  return Buffer.from(parsed as number[]);
}

/** Strict base64 decode to exactly 64 bytes, or null. */
function parseBase64(text: string): Buffer | null {
  const trimmed = text.trim();
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(trimmed)) return null;
  const buf = Buffer.from(trimmed, "base64");
  // Round-trip guard: re-encoding must reproduce the input (catches partial decodes).
  if (buf.length !== 64 || buf.toString("base64").replace(/=+$/, "") !== trimmed.replace(/=+$/, "")) {
    return null;
  }
  return buf;
}

/** Base58 decode to exactly 64 bytes, or null (repo's own BigInt base58). */
function parseBase58(text: string): Buffer | null {
  try {
    const buf = base58Decode(text.trim());
    return buf.length === 64 ? buf : null;
  } catch {
    return null;
  }
}

/** Decode a 64-byte secret from any of the accepted textual shapes. */
export function parseSolanaSecret(text: string): { bytes: Buffer; format: SolanaKeypair["sourceFormat"] } | null {
  const trimmed = text.trim();
  const json = parseJsonArray(trimmed);
  if (json) return { bytes: json, format: "json-array" };
  // base64 carries '+' '/' or '=' padding — disambiguates from base58.
  if (/[+/=]/.test(trimmed)) {
    const b64 = parseBase64(trimmed);
    if (b64) return { bytes: b64, format: "base64" };
  }
  const b58 = parseBase58(trimmed);
  if (b58) return { bytes: b58, format: "base58" };
  return null;
}

/**
 * Parse + validate a Solana keypair from a file path or a literal string.
 * Throws a clear Error when no accepted shape matches or the keypair is
 * inconsistent (pubkey !== ed25519(seed)).
 */
export async function parseSolanaKeypair(source: string): Promise<SolanaKeypair> {
  let text: string;
  if (existsSync(source)) {
    text = readFileSync(source, "utf8");
  } else {
    text = source;
  }

  const parsed = parseSolanaSecret(text);
  if (parsed === null) {
    throw new Error(
      `solana: "${source}" is not a recognizable keypair — expected a keypair.json ` +
        `(64-number array), a base64/base58 64-byte secret, or a literal base58 string`
    );
  }

  const { bytes, format } = parsed;
  const seed = bytes.subarray(0, 32);
  const pubkey = bytes.subarray(32, 64);

  // Validate: ed25519 seed -> public key must match the stored last 32 bytes.
  const keypair = await Ed25519.makeKeypair(new Uint8Array(seed));
  const derived = Buffer.from(keypair.pubkey);
  if (!derived.equals(pubkey)) {
    throw new Error(
      "solana: invalid keypair — the public key does not match the ed25519 seed " +
        "(last 32 bytes must be the seed's public key)"
    );
  }

  return { seed: Buffer.from(seed), pubkey: Buffer.from(pubkey), sourceFormat: format };
}

export interface SolanaCommandInput {
  keypair: string;
  out?: string;
  ctx: CliContext;
}

export interface SolanaCommandResult {
  ok: boolean;
  /** Base58 address (public key) — non-sensitive. */
  address: string | null;
  /** Whether the base58 private key was emitted to the terminal. */
  privateKeyEmitted: boolean;
  /**
   * ADDITIVE (UI sync surface; the CLI ignores it): the base58 private key
   * when emitted — same value as the terminal-only reportSecret line. UI sync
   * adapters split it off the response into `secrets` (never persisted).
   */
  privateKey?: string | null;
  /** Whether keypair.json was written via --out. */
  written: string | null;
  error?: string;
}

/** Run the solana command. Parses, validates, emits (secrets terminal-only). */
export async function runSolana(input: SolanaCommandInput): Promise<SolanaCommandResult> {
  const { ctx } = input;
  const { logger } = ctx;

  let keypair: SolanaKeypair;
  try {
    keypair = await parseSolanaKeypair(input.keypair);
  } catch (err) {
    const message = (err as Error).message;
    logger.error(message);
    ctx.out.write(red(message) + "\n");
    return { ok: false, address: null, privateKeyEmitted: false, written: null, error: message };
  }

  const address = base58Encode(keypair.pubkey);
  const secret64 = Buffer.concat([keypair.seed, keypair.pubkey]);
  const privateKeyB58 = base58Encode(secret64);

  logger.report(green(`✓ Solana keypair valid (${keypair.sourceFormat} input)`));
  logger.report(gray(`  address: ${address}`));
  // Terminal only (guide §8.4): the private key never reaches a log file.
  logger.reportSecret(`  private key (terminal only): ${privateKeyB58}`);
  // Log-safe summary: format + address only, never the private key.
  logger.info(`solana: keypair parsed (source=${keypair.sourceFormat}, address=${address})`);

  let written: string | null = null;
  if (input.out) {
    // keypair.json = JSON array of 64 numbers (solana-keygen format). The file
    // contains the secret, so it is written 0600 and never logged beyond its path.
    writeFileSync(input.out, JSON.stringify(Array.from(secret64)), { mode: 0o600 });
    written = input.out;
    logger.report(gray(`  wrote keypair.json: ${input.out}`));
  }

  return { ok: true, address, privateKeyEmitted: true, privateKey: privateKeyB58, written };
}

/** Register `recover solana --keypair <file|base58-string> [--out <file>]`. */
export function registerSolana(program: Command): void {
  program
    .command("solana")
    .description("Import a Solana keypair JSON/base58 export and emit the Phantom-format private key")
    .requiredOption(
      "--keypair <source>",
      "keypair.json path (recommended — a file path avoids ps aux + shell history), or a literal base58/base64 secret (argv leaks via ps aux + shell history)"
    )
    .option("--out <file>", "also write a solana-keygen-format keypair.json to this path")
    .action((opts: Record<string, unknown>, command: Command) => {
      const ctx = buildContextFromCommand(command);
      return runSolana({
        keypair: String(opts.keypair),
        out: typeof opts.out === "string" ? opts.out : undefined,
        ctx,
      })
        .then(() => undefined)
        .catch((err: Error) => {
          ctx.logger.error(`solana: ${err.message}`);
          process.exitCode = 1;
        });
    });
}