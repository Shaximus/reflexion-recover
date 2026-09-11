// `recover identify <file>` — classify a wallet file and print what was found.
//
// OFFLINE ONLY: detection + plugin resolution are pure, local crypto. No
// network access.
//
// The printed extraction is a REDACTED structural summary: the recognized
// fields are listed by name and only clearly non-sensitive scalar values are
// shown. Encrypted material (cipher / mac / salt) and any long hex token are
// shown as "<redacted>", so a found password or mnemonic can never leak
// through this report (guide §8.4).

import { Command } from "commander";
import { green, yellow, red, gray } from "../colors.js";

import { detectWallet } from "../../identify/index.js";
import { getPlugin } from "../../identify/registry.js";
import type { WalletDetectionResult } from "../../identify/index.js";
import type { WalletType } from "../../types/wallet.js";
import { buildContextFromCommand } from "../context.js";

export interface IdentifyInput {
  file: string;
  ctx: CliContext;
}

/** The structured outcome of an identify run (safe to inspect / assert). */
export interface IdentifyResult {
  ok: boolean;
  detected: boolean;
  type: WalletType;
  confidence: number;
  version: string | null;
  /** Whether a plugin is registered for the detected type (crack/decrypt-ready). */
  pluginAvailable: boolean;
  /** Redacted structural summary — never carries secret values. */
  redactedParams: Record<string, unknown>;
  /** The exact lines written to the terminal report. */
  reportLines: string[];
  error?: string;
}

import type { CliContext } from "../context.js";

// Scalar field names that are safe to echo back (names / short metadata only).
const SAFE_SCALAR_KEYS = new Set([
  "version",
  "wallet_type",
  "id",
  "keyRingName",
  "coinType",
  "magic",
  "prefix",
  "name",
]);

// A field whose name implies secret / encrypted material: its value is redacted.
const SECRET_KEY_RE =
  /(cipher|mac|salt|secret|password|priv|sensitive|aes|iv|data|crypted|encrypted|hash|pubkey|pub_key|token|private)/i;

/**
 * Produce a redacted structural summary of the detector's extracted params.
 * - plain objects  -> `{ __type: "object", keys: [...] }` (names only)
 * - arrays         -> `{ __type: "array", length: n }`
 * - scalars        -> the value, unless the key looks secret or it is a long
 *                     hex-like token, in which case "<redacted>"
 */
function redactParams(params: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(params)) {
    // Non-object (primitives incl. null): number/boolean are safe; a string is
    // redacted unless it is a known-safe short metadata field.
    if (value === null || typeof value !== "object") {
      if (typeof value === "string") {
        if (
          SECRET_KEY_RE.test(key) ||
          value.length > 40 ||
          /^[0-9a-f]{16,}$/i.test(value.trim())
        ) {
          out[key] = "<redacted>";
        } else if (SAFE_SCALAR_KEYS.has(key)) {
          out[key] = value;
        } else {
          out[key] = "<redacted>";
        }
      } else {
        out[key] = value;
      }
      continue;
    }
    // value is an object (typeof === "object" and not null)
    if (Array.isArray(value)) {
      out[key] = { __type: "array", length: value.length };
      continue;
    }
    // plain object -> summarize by key names only (no values)
    out[key] = { __type: "object", keys: Object.keys(value as object) };
  }
  return out;
}

function confidenceLabel(confidence: number): string {
  if (confidence >= 0.9) return "high";
  if (confidence >= 0.6) return "medium";
  if (confidence > 0) return "low";
  return "none";
}

/**
 * Run the identify command. Reads the file, classifies it, resolves a plugin,
 * and prints a redacted report to the terminal. Returns a structured result so
 * callers (and tests) can assert on the verdict without parsing stdout.
 */
export async function runIdentify(input: IdentifyInput): Promise<IdentifyResult> {
  const { file, ctx } = input;
  const { logger } = ctx;
  const lines: string[] = [];

  const emit = (line: string): void => {
    lines.push(line);
    logger.report(line);
  };

  // 1. Classify the file.
  let detection: WalletDetectionResult;
  try {
    detection = detectWallet({ kind: "path", path: file });
  } catch (err) {
    const message = `identify: failed to read "${file}": ${(err as Error).message}`;
    logger.error(message);
    emit(red(message));
    return {
      ok: false,
      detected: false,
      type: "unknown",
      confidence: 0,
      version: null,
      pluginAvailable: false,
      redactedParams: {},
      reportLines: lines,
      error: message,
    };
  }

  // 2. Print the verdict.
  const color = detection.type === "unknown" ? red : green;
  emit(color(`Wallet type: ${detection.type}`));
  emit(
    gray(
      `  confidence: ${detection.confidence.toFixed(2)} (${confidenceLabel(detection.confidence)})`
    )
  );
  if (detection.version) emit(gray(`  version: ${detection.version}`));

  // 3. Resolve a plugin (only meaningful for a detected, registered type).
  let pluginAvailable = false;
  if (detection.type !== "unknown" && detection.confidence > 0.5) {
    try {
      const plugin = getPlugin(detection.type);
      pluginAvailable = true;
      emit(green(`  plugin: ${plugin.displayName} (available for crack/decrypt)`));
    } catch {
      emit(
        yellow(`  plugin: none registered for "${detection.type}" yet — detection only`)
      );
    }
  } else {
    emit(gray("  plugin: not applicable (confidence too low to crack)"));
  }

  // 4. Redacted structural summary of the extracted params.
  if (Object.keys(detection.extractedParams).length > 0) {
    emit(gray("  extracted structure (values redacted):"));
    const redacted = redactParams(detection.extractedParams);
    emit(gray(`  ${JSON.stringify(redacted, null, 2).replace(/\n/g, "\n  ")}`));
  }

  const detected = detection.type !== "unknown" && detection.confidence > 0;
  return {
    ok: true,
    detected,
    type: detection.type,
    confidence: detection.confidence,
    version: detection.version,
    pluginAvailable,
    redactedParams: redactParams(detection.extractedParams),
    reportLines: lines,
  };
}

/** Register `recover identify <file>` on the commander program. */
export function registerIdentify(program: Command): void {
  program
    .command("identify")
    .description("Classify a wallet file and print its type, confidence, and params")
    .argument("<file>", "path to the wallet file to identify")
    .action((file: string, _opts: unknown, command: Command) => {
      const ctx = buildContextFromCommand(command);
      void runIdentify({ file, ctx }).catch((err: Error) => {
        ctx.logger.error(`identify: ${(err as Error).message}`);
        process.exitCode = 1;
      });
    });
}
