// `recover key-forensics --mode <wif-repair|xprv-repair|nonce-reuse|bip85>` —
// non-brute-force recovery of key material from local artifacts (task G).
//
// OFFLINE ONLY: pure local crypto / file I/O. No network calls anywhere.
//
// ONE top-level command with a --mode switch (controller decision: four
// methods, one capability; mode-specific flags below). Mode map:
//
//   --mode wif-repair  --key <damaged-wif-or-hex> [--max-unknown N] [--all]
//       G2: damaged WIF (51/52 chars) or 64-hex key with `?`/`.` masks over
//       unreadable characters; repaired by Base58Check checksum + range filter.
//       Default stops at the first valid repair; --all enumerates every one.
//       The damaged key itself is NOT a secret (it is already damaged), so it
//       travels on argv via --key; the REPAIRED key is a secret and is printed
//       terminal-only via reportSecret.
//   --mode xprv-repair --key <damaged-xprv> [--max-unknown N] [--all]
//       G3: same engine, BIP-32 extended keys (SLIP-132 version table).
//   --mode nonce-reuse --signatures <file.json|file.csv> [--pubkey <hex>]
//       G1: exported (z, r, s[, pubkey]) rows; reused r values are solved for
//       the private key. JSON rows or CSV with a header row (z/r/s columns,
//       pubkey optional).
//   --mode bip85 (--mnemonic|--mnemonic-file|--mnemonic-stdin | --seed-hex <hex>)
//       [--apps 2,32,39,128169] [--words 12] [--hex-bytes 32] [--indices 0-4]
//       G4: re-derive BIP-85 application entropy/mnemonics from a known parent
//       seed. Mnemonic input uses the secret-input resolver (never argv in the
//       recommended forms); raw seeds arrive via --seed-hex (documented argv
//       exposure, same trade-off as the legacy --mnemonic flag).
//
// SECURITY (guide §8.4): recovered keys / WIFs / xprvs / entropy / mnemonics
// go to the terminal via logger.reportSecret ONLY. Logs and report lines carry
// counts, formats, paths and verification status — never key material.

import { readFileSync } from "node:fs";
import { Command } from "commander";
import { green, yellow, gray } from "../colors.js";

import {
  parseSignatureFile,
  recoverFromReuse,
  repairWif,
  repairExtendedKey,
  deriveBip85,
  bip85RootFromMnemonic,
  bip85RootFromSeedHex,
  BIP85_APPS,
  BIP39_WORD_COUNTS,
  type Bip85App,
  type Bip85Request,
} from "../../key-forensics/index.js";
import { resolveSecretInput } from "../secret-input.js";
import { buildContextFromCommand } from "../context.js";
import type { CliContext } from "../context.js";

/** The four key-forensics modes. */
export const KEY_FORENSICS_MODES = [
  "wif-repair",
  "xprv-repair",
  "nonce-reuse",
  "bip85",
] as const;
export type KeyForensicsMode = (typeof KEY_FORENSICS_MODES)[number];

export interface KeyForensicsInput {
  mode: KeyForensicsMode;
  /** --key: damaged WIF/hex (repair modes). */
  key?: string;
  /** --signatures: exported signatures file (nonce-reuse). */
  signatures?: string;
  /** --pubkey: optional hex pubkey for nonce-reuse verification. */
  pubkey?: string;
  /** --max-unknown: mask-count cap (repair modes, default 4). */
  maxUnknown?: number;
  /** --all: enumerate every valid repair instead of the first. */
  all?: boolean;
  /** bip85 secret-input resolver fields (mnemonic family). */
  mnemonic?: string;
  mnemonicFile?: string;
  mnemonicStdin?: boolean;
  /** --seed-hex: raw BIP-32 seed hex (bip85 alternative to the mnemonic). */
  seedHex?: string;
  /** --apps: comma-separated BIP-85 app numbers (default all four). */
  apps?: string;
  /** --words: BIP-39 word count for app 39' (default 12). */
  words?: number;
  /** --hex-bytes: app 128169' entropy byte count (default 32). */
  hexBytes?: number;
  /** --indices: index spec "0-4" or "0,2,3" (default "0-4"). */
  indices?: string;
  /**
   * Progress seam (additive — the CLI passes none): repair modes only; called
   * with the running examined count IN ADDITION to the ctx.logger.info line
   * (both, never either/or). Counts only — never key material.
   */
  onProgress?: (n: number) => void;
  /**
   * Cancellation seam (additive — the CLI passes none): repair modes only,
   * forwarded to repairWif/repairExtendedKey; a cancelled repair sets
   * KeyForensicsResult.cancelled.
   */
  shouldCancel?: () => boolean;
  ctx: CliContext;
}

export interface KeyForensicsResult {
  ok: boolean;
  mode: KeyForensicsMode;
  message: string;
  /** Number of secret artifacts recovered (0 for not-found results). */
  secretCount: number;
  /**
   * ADDITIVE (UI job surface; the CLI ignores it): the recovered secret
   * artifacts — the same values the reportSecret calls above emit, with the
   * PRIMARY artifact first per recovery (wif-repair: "wif"; xprv-repair: the
   * "xprv"/"xpub"; nonce-reuse: "privateKey"; bip85: the derivation path)
   * followed by supplementary values ("key-hex" etc.). Empty when nothing was
   * recovered.
   */
  secrets?: { name: string; value: string }[];
  /** True only when a repair was aborted via shouldCancel (additive; the CLI ignores it). */
  cancelled?: boolean;
}

/** Parse an index spec: "0-4" (inclusive range) or "0,2,3" (list); mixed allowed. */
export function parseIndices(spec: string): number[] {
  const out: number[] = [];
  for (const part of spec.split(",").map((p) => p.trim()).filter((p) => p !== "")) {
    const range = /^(\d+)-(\d+)$/.exec(part);
    if (range) {
      const lo = Number(range[1]);
      const hi = Number(range[2]);
      if (hi < lo) throw new Error(`key-forensics: inverted index range "${part}"`);
      if (hi - lo > 999) throw new Error(`key-forensics: index range "${part}" spans more than 1000`);
      for (let i = lo; i <= hi; i++) out.push(i);
    } else if (/^\d+$/.test(part)) {
      out.push(Number(part));
    } else {
      throw new Error(`key-forensics: bad index spec "${part}" — expected "0-4" or "0,2,3"`);
    }
  }
  if (out.length === 0) throw new Error("key-forensics: --indices resolved to no indices");
  return [...new Set(out)];
}

async function runWifRepair(input: KeyForensicsInput): Promise<KeyForensicsResult> {
  const { ctx } = input;
  const emit = (line: string): void => ctx.logger.report(line);
  if (input.key === undefined) {
    const message = "key-forensics: wif-repair needs --key <damaged-wif-or-hex>";
    ctx.logger.error(message);
    emit(message);
    return { ok: false, mode: input.mode, message, secretCount: 0 };
  }
  let result;
  try {
    result = await repairWif(input.key, {
      maxUnknown: input.maxUnknown,
      all: input.all,
      // BOTH-call semantics: the additive input seam fires beside the
      // unchanged logger line (CLI passes no seam).
      onProgress: (n) => {
        input.onProgress?.(n);
        ctx.logger.info(`key-forensics: examined ${n.toLocaleString()} candidate(s)...`);
      },
      shouldCancel: input.shouldCancel,
    });
  } catch (err) {
    const message = `key-forensics: wif-repair failed — ${(err as Error).message}`;
    ctx.logger.error(message);
    emit(message);
    return { ok: false, mode: input.mode, message, secretCount: 0 };
  }
  emit(gray(`[key-forensics] wif-repair (${result.format} input, ${result.maskCount} masked position(s), ${result.combinations.toLocaleString()} combination(s))`));
  emit(result.ok ? green(result.message) : yellow(result.message));
  // Non-sensitive progress line: counts only — never key material.
  ctx.logger.info(
    `key-forensics: wif-repair examined ${result.examined} candidate(s), ${result.candidates.length} valid`
  );
  const secrets: { name: string; value: string }[] = [];
  for (const c of result.candidates) {
    emit(
      `  ${c.compressed ? "compressed" : "uncompressed"} WIF  legacy ${c.addressP2pkh}  segwit ${c.addressP2wpkh}` +
        (c.swappedKeyHex !== undefined ? gray("  (+ byte-reversed candidate also in range)") : "")
    );
    ctx.logger.reportSecret(`  recovered key (hex): ${c.keyHex}`);
    ctx.logger.reportSecret(`  repaired WIF: ${c.wif}`);
    if (c.swappedKeyHex !== undefined) {
      ctx.logger.reportSecret(`  byte-reversed alternative key (hex): ${c.swappedKeyHex}`);
    }
    // Additive: primary artifact (repaired WIF) first per candidate,
    // supplementary hex values after — mirrors the reportSecret emissions.
    secrets.push({ name: "wif", value: c.wif });
    secrets.push({ name: "key-hex", value: c.keyHex });
    if (c.swappedKeyHex !== undefined) {
      secrets.push({ name: "key-hex-swapped", value: c.swappedKeyHex });
    }
  }
  return {
    ok: result.ok,
    mode: input.mode,
    message: result.message,
    secretCount: result.candidates.length,
    secrets,
    ...(result.cancelled === true ? { cancelled: true } : {}),
  };
}

async function runXprvRepair(input: KeyForensicsInput): Promise<KeyForensicsResult> {
  const { ctx } = input;
  const emit = (line: string): void => ctx.logger.report(line);
  if (input.key === undefined) {
    const message = "key-forensics: xprv-repair needs --key <damaged-xprv>";
    ctx.logger.error(message);
    emit(message);
    return { ok: false, mode: input.mode, message, secretCount: 0 };
  }
  let result;
  try {
    result = await repairExtendedKey(input.key, {
      maxUnknown: input.maxUnknown,
      all: input.all,
      // BOTH-call semantics: the additive input seam fires beside the
      // unchanged logger line (CLI passes no seam).
      onProgress: (n) => {
        input.onProgress?.(n);
        ctx.logger.info(`key-forensics: examined ${n.toLocaleString()} candidate(s)...`);
      },
      shouldCancel: input.shouldCancel,
    });
  } catch (err) {
    const message = `key-forensics: xprv-repair failed — ${(err as Error).message}`;
    ctx.logger.error(message);
    emit(message);
    return { ok: false, mode: input.mode, message, secretCount: 0 };
  }
  emit(gray(`[key-forensics] xprv-repair (${result.maskCount} masked position(s), ${result.combinations.toLocaleString()} combination(s))`));
  emit(result.ok ? green(result.message) : yellow(result.message));
  ctx.logger.info(
    `key-forensics: xprv-repair examined ${result.examined} candidate(s), ${result.candidates.length} valid`
  );
  const secrets: { name: string; value: string }[] = [];
  for (const c of result.candidates) {
    emit(`  ${c.format} (chain code ${c.chainCodeHex.slice(0, 8)}...)`);
    ctx.logger.reportSecret(`  repaired ${c.format}: ${c.extendedKey}`);
    if (c.privateKeyHex !== undefined) {
      ctx.logger.reportSecret(`  private key (hex): ${c.privateKeyHex}`);
    }
    // Additive: private key first per candidate when recoverable — the
    // repaired extended key can be a public xpub artifact (no private key
    // recovered), which is not a secret in the vault sense.
    if (c.privateKeyHex !== undefined) {
      secrets.push({ name: "private-key-hex", value: c.privateKeyHex });
      secrets.push({ name: c.format, value: c.extendedKey });
    } else {
      secrets.push({ name: c.format, value: c.extendedKey });
    }
  }
  return {
    ok: result.ok,
    mode: input.mode,
    message: result.message,
    secretCount: result.candidates.length,
    secrets,
    ...(result.cancelled === true ? { cancelled: true } : {}),
  };
}

function runNonceReuse(input: KeyForensicsInput): KeyForensicsResult {
  const { ctx } = input;
  const emit = (line: string): void => ctx.logger.report(line);
  if (input.signatures === undefined) {
    const message = "key-forensics: nonce-reuse needs --signatures <file.json|file.csv>";
    ctx.logger.error(message);
    emit(message);
    return { ok: false, mode: input.mode, message, secretCount: 0 };
  }
  let text: string;
  try {
    text = readFileSync(input.signatures, "utf8");
  } catch (err) {
    const message = `key-forensics: cannot read --signatures "${input.signatures}" — ${(err as Error).message}`;
    ctx.logger.error(message);
    emit(message);
    return { ok: false, mode: input.mode, message, secretCount: 0 };
  }
  let rows;
  try {
    rows = parseSignatureFile(text, input.signatures);
  } catch (err) {
    const message = `key-forensics: ${(err as Error).message}`;
    ctx.logger.error(message);
    emit(message);
    return { ok: false, mode: input.mode, message, secretCount: 0 };
  }
  if (input.pubkey !== undefined) {
    const pk = input.pubkey.trim().toLowerCase().replace(/^0x/, "");
    if (pk.length !== 66 && pk.length !== 130) {
      const message = `key-forensics: --pubkey must be 66 (compressed) or 130 (uncompressed) hex chars`;
      ctx.logger.error(message);
      emit(message);
      return { ok: false, mode: input.mode, message, secretCount: 0 };
    }
    for (const row of rows) row.pubkey = pk;
  }
  const report = recoverFromReuse(rows);
  emit(
    gray(
      `[key-forensics] nonce-reuse: ${report.scannedRows} row(s), ${report.reusedRGroups} reused-r group(s), ` +
        `${report.solvedPairs} solved pair(s), ${report.failedPairs} failed verification, ${report.skippedDegenerate} degenerate`
    )
  );
  for (const note of report.notes) emit(gray(`  note: ${note}`));
  ctx.logger.info(
    `key-forensics: nonce-reuse scanned ${report.scannedRows} row(s), ` +
      `${report.recoveries.length} recovery(ies)`
  );
  if (report.recoveries.length === 0) {
    const message =
      "key-forensics: no private key recovered — no reused r value produced a verifiable key " +
      "(expected for non-reuse input)";
    emit(yellow(message));
    return { ok: false, mode: input.mode, message, secretCount: 0 };
  }
  const secrets: { name: string; value: string }[] = [];
  for (const rec of report.recoveries) {
    emit(green(`  + recovered key (${rec.verification === "pubkey" ? "verified against pubkey" : "nonce-reuse verified"}) — ${rec.provenance}`));
    ctx.logger.reportSecret(`  recovered private key (hex): ${rec.dHex}`);
    // Additive: the recovered private key per reused-r group.
    secrets.push({ name: "privateKey", value: rec.dHex });
  }
  const message = `key-forensics: recovered ${report.recoveries.length} private key(s) from reused nonces`;
  emit(green(message));
  return { ok: true, mode: input.mode, message, secretCount: report.recoveries.length, secrets };
}

function runBip85(input: KeyForensicsInput): KeyForensicsResult {
  const { ctx } = input;
  const emit = (line: string): void => ctx.logger.report(line);

  // Parent root: mnemonic resolver OR raw seed hex (documented argv trade-off).
  let root;
  try {
    if (input.seedHex !== undefined) {
      if (input.mnemonic !== undefined || input.mnemonicFile !== undefined || input.mnemonicStdin === true) {
        const message = "key-forensics: bip85 takes --seed-hex OR the mnemonic family, not both";
        ctx.logger.error(message);
        emit(message);
        return { ok: false, mode: input.mode, message, secretCount: 0 };
      }
      root = bip85RootFromSeedHex(input.seedHex);
    } else {
      const secret = resolveSecretInput({
        command: "key-forensics",
        name: "mnemonic",
        direct: input.mnemonic,
        file: input.mnemonicFile,
        stdin: input.mnemonicStdin,
      });
      if (!secret.ok) {
        ctx.logger.error(secret.error);
        emit(secret.error);
        return { ok: false, mode: input.mode, message: secret.error, secretCount: 0 };
      }
      root = bip85RootFromMnemonic(secret.value);
    }
  } catch (err) {
    const message = `key-forensics: ${(err as Error).message}`;
    ctx.logger.error(message);
    emit(message);
    return { ok: false, mode: input.mode, message, secretCount: 0 };
  }

  // Parse --apps / --indices / app parameters.
  let apps: Bip85App[];
  try {
    const appSpec = (input.apps ?? BIP85_APPS.join(",")).split(",").map((s) => s.trim()).filter((s) => s !== "");
    apps = appSpec.map((s) => {
      const n = Number(s);
      if (!BIP85_APPS.includes(n as Bip85App)) {
        throw new Error(`unknown app "${s}" — supported: ${BIP85_APPS.join(", ")}`);
      }
      return n as Bip85App;
    });
  } catch (err) {
    const message = `key-forensics: ${(err as Error).message}`;
    ctx.logger.error(message);
    emit(message);
    return { ok: false, mode: input.mode, message, secretCount: 0 };
  }
  let indices: number[];
  try {
    indices = parseIndices(input.indices ?? "0-4");
  } catch (err) {
    const message = `key-forensics: ${(err as Error).message}`;
    ctx.logger.error(message);
    emit(message);
    return { ok: false, mode: input.mode, message, secretCount: 0 };
  }
  const words = input.words ?? 12;
  if (!BIP39_WORD_COUNTS.includes(words as (typeof BIP39_WORD_COUNTS)[number])) {
    const message = `key-forensics: --words must be one of ${BIP39_WORD_COUNTS.join("/")}, got ${words}`;
    ctx.logger.error(message);
    emit(message);
    return { ok: false, mode: input.mode, message, secretCount: 0 };
  }
  const hexBytes = input.hexBytes ?? 32;

  emit(gray(`[key-forensics] bip85: apps ${apps.join(",")}, indices ${indices.join(",")} (offline)`));
  const secrets: { name: string; value: string }[] = [];
  let secretCount = 0;
  for (const app of apps) {
    for (const index of indices) {
      const req: Bip85Request = {
        app,
        index,
        words: words as (typeof BIP39_WORD_COUNTS)[number],
        hexBytes,
      };
      try {
        const d = deriveBip85(root, req);
        emit(green(`  + ${d.label}  ${d.path}`));
        if (d.mnemonicValid === true) emit(gray("    BIP-39 checksum: valid"));
        else if (d.mnemonicValid === false) emit(yellow("    BIP-39 checksum: INVALID (should not happen)"));
        ctx.logger.reportSecret(`    ${d.label}: ${d.secret}`);
        // Additive: name = the derivation path (unique per app/index).
        secrets.push({ name: d.path, value: d.secret });
        secretCount++;
      } catch (err) {
        emit(yellow(`  ! app ${app}' index ${index}: ${(err as Error).message}`));
      }
    }
  }
  ctx.logger.info(`key-forensics: bip85 derived ${secretCount} artifact(s)`);
  const message =
    secretCount > 0
      ? `key-forensics: derived ${secretCount} BIP-85 artifact(s) — printed terminal-only`
      : "key-forensics: no BIP-85 artifacts derived";
  emit(secretCount > 0 ? green(message) : yellow(message));
  return { ok: secretCount > 0, mode: input.mode, message, secretCount, secrets };
}

/** Run the key-forensics command for one mode. */
export async function runKeyForensics(input: KeyForensicsInput): Promise<KeyForensicsResult> {
  switch (input.mode) {
    case "wif-repair":
      return runWifRepair(input);
    case "xprv-repair":
      return runXprvRepair(input);
    case "nonce-reuse":
      return runNonceReuse(input);
    case "bip85":
      return runBip85(input);
  }
}

/** Register `recover key-forensics --mode <mode> [...]`. */
export function registerKeyForensics(program: Command): void {
  program
    .command("key-forensics")
    .description(
      "Recover key material from local artifacts without brute force: WIF/xprv checksum repair, ECDSA nonce-reuse recovery, BIP-85 derived entropy (offline)"
    )
    .option(
      "--mode <mode>",
      `recovery method: ${KEY_FORENSICS_MODES.join(" | ")}`
    )
    .option("--key <damaged-key>", "repair modes: the damaged WIF/hex/xprv string; `?` or `.` masks each unreadable character")
    .option("--max-unknown <n>", "repair modes: maximum masked characters to accept (default 4)", "4")
    .option("--all", "repair modes: enumerate EVERY valid repair instead of stopping at the first")
    .option("--signatures <file>", "nonce-reuse: exported signatures file — JSON rows [{z,r,s[,pubkey]}] or CSV with a z/r/s header row")
    .option("--pubkey <hex>", "nonce-reuse: optional 66/130-hex pubkey to verify recovered keys against")
    .option("--mnemonic <phrase>", "bip85: parent BIP-39 mnemonic (secret; argv leaks — prefer --mnemonic-file/--mnemonic-stdin)")
    .option("--mnemonic-file <path>", "bip85: read the parent mnemonic from a file (recommended; chmod 600)")
    .option("--mnemonic-stdin", "bip85: read the parent mnemonic from stdin")
    .option("--seed-hex <hex>", "bip85: raw BIP-32 seed hex instead of a mnemonic (argv exposure applies)")
    .option("--apps <list>", "bip85: comma-separated app numbers", BIP85_APPS.join(","))
    .option("--words <n>", "bip85: BIP-39 word count for app 39' (12|15|18|21|24)", "12")
    .option("--hex-bytes <n>", "bip85: app 128169' entropy byte count (16..64)", "32")
    .option("--indices <spec>", "bip85: index spec, range or list", "0-4")
    .action(async (opts: Record<string, unknown>, command: Command) => {
      const ctx = buildContextFromCommand(command);
      const mode = typeof opts.mode === "string" ? opts.mode : undefined;
      if (mode === undefined || !(KEY_FORENSICS_MODES as readonly string[]).includes(mode)) {
        ctx.logger.error(
          `key-forensics: --mode is required — expected one of: ${KEY_FORENSICS_MODES.join(" | ")}`
        );
        process.exitCode = 1;
        return;
      }
      const result = await runKeyForensics({
        mode: mode as KeyForensicsMode,
        key: typeof opts.key === "string" ? opts.key : undefined,
        signatures: typeof opts.signatures === "string" ? opts.signatures : undefined,
        pubkey: typeof opts.pubkey === "string" ? opts.pubkey : undefined,
        maxUnknown: opts.maxUnknown !== undefined ? Number(opts.maxUnknown) : undefined,
        all: opts.all === true,
        mnemonic: typeof opts.mnemonic === "string" ? opts.mnemonic : undefined,
        mnemonicFile: typeof opts.mnemonicFile === "string" ? opts.mnemonicFile : undefined,
        mnemonicStdin: opts.mnemonicStdin === true,
        seedHex: typeof opts.seedHex === "string" ? opts.seedHex : undefined,
        apps: typeof opts.apps === "string" ? opts.apps : undefined,
        words: opts.words !== undefined ? Number(opts.words) : undefined,
        hexBytes: opts.hexBytes !== undefined ? Number(opts.hexBytes) : undefined,
        indices: typeof opts.indices === "string" ? opts.indices : undefined,
        ctx,
      });
      if (!result.ok) process.exitCode = 1;
    });
}
