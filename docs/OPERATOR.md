# Operator Manual

This document explains how to run a crypto-wallet recovery engagement end-to-end
with `reflexion-recover`. The tool is offline-first: no command contacts the
network, and all secret material is handled locally.

---

## 1. Installation

```bash
npm install
npm run build        # produces dist/index.js
```

The CLI binary is `recover`. During development you can also run
`npm run dev` (via `tsx src/index.ts`).

---

## 2. The workflow

A typical engagement follows this pipeline:

```
intake  →  identify  →  crack  →  decrypt  →  report  →  wipe
```

| Stage    | Command | What it does |
|----------|---------|--------------|
| **intake**  | `recover intake --output profile.json` | Interactive questionnaire that builds a `PasswordProfile` (names, words, numbers, delimiters, leet, …). |
| **identify** | `recover identify <wallet-file>` | Auto-detects the wallet type (confidence-scored). |
| **crack**     | `recover crack <wallet-file> profile.json` | Targeted candidate search + verification. Stops on the first verified match. |
| **decrypt**   | `recover decrypt <wallet-file> --password <pw> [--expected-address <addr>]` | Independent re-derivation / confirmation. |
| **report**    | `recover report <session-dir> [--format md|pdf]` | Produces the client-facing recovery report. |
| **wipe**      | `recover wipe <session-dir> [--dry-run]` | Securely destroys the session directory (overwrite-before-unlink). |

Useful global flags:
- `--session-dir <dir>` — where checkpoints and reports live for a run.
- `-v / --verbose` — extra (non-sensitive) terminal output.
- `--log-file <path>` — append a non-sensitive log (never a password/mnemonic).

### Crack options
- `-w, --workers <n>` — worker threads (defaults to the core count; `1` is the
  deterministic, correctness-first path).
- `-m, --max-candidates <n>` — cap the search (defaults to the estimated search
  space, or a large fallback).
- Checkpointing is automatic: progress is written to
  `<session-dir>/crack-checkpoint.json` (or beside the wallet file), so a run can
  be resumed without re-verifying already-tested candidates. A resume is only
  honored when the checkpoint's `profileFile` and `walletFile` match the current
  run; otherwise the engine starts fresh to stay correct.

---

## 3. Fee structure

Computed in `src/report/generator.ts` (`calculateFee`) and shown in the report:

- **15% of the recovered value**, with a **minimum of $500 USD**.
- `totalFee = max(15% × recoveredValue, 500)`.
- If nothing was recovered (`recoveredValue ≤ 0`), the fee is **$0**.

Examples:
- Recovered $10,000 → fee = max($1,500, $500) = **$1,500**.
- Recovered $1,000  → fee = max($150, $500)  = **$500** (minimum applies).
- Recovered $0      → fee = **$0**.

Pass `--value <usd>` to `report` (or rely on `recovery-result.json`) so the fee
is shown in the deliverable.

---

## 4. Offline guarantee

This tool is offline by construction (guide §8.3):
- No command makes a network call. Cracking, decryption, identification,
  forensics, reporting, and wiping are all local crypto / file I/O.
- Address verification compares against a **client-provided expected address**,
  never a chain query.
- The only dependency that could touch a browser is `md-to-pdf` (PDF rendering),
  which uses a **local headless Chromium** and still makes no network requests.
  PDF is optional — see §5.

---

## 5. Report & PDF behavior

The `report` command always writes these to the session dir:
- `recovery-report.md` — the human-readable report (secret-free by design).
- `recovery-report.json` — the structured report; contains the **encrypted**
  credentials only, never plaintext.
- `recovery-credentials.enc` — AES-256-GCM blob of the recovered secret
  material, protected by a **client-chosen protection password** (distinct from
  the cracked password). The key is derived via PBKDF2-HMAC-SHA256
  (200,000 iterations) with a random salt; the stored `protectionPassword` is
  only a SHA-256 *verifier* hash, so the raw protection password never lands on
  disk.

**`--format pdf`**: attempts to render `recovery-report.pdf` via `md-to-pdf`.
md-to-pdf is run in an isolated child process with a hard timeout so it can
never hang the CLI. If md-to-pdf / a headless browser is unavailable, the render
**degrades gracefully**: the markdown + `.enc` remain the complete, primary
deliverable, and the command reports that the PDF was skipped. The PDF is a
convenience, not a requirement.

---

## 6. Secure wipe (end of engagement)

After delivering the report, destroy the session directory:

```bash
recover wipe <session-dir> --dry-run   # preview: nothing is deleted
recover wipe <session-dir>             # execute: overwrite-before-unlink
```

Behavior (guide §8.1):
- Every file is overwritten with random data (3 passes by default; `--passes N`
  overrides) **before** it is unlinked — a plain `rm` is never used.
- The session directory is then removed (empty dirs, deepest first).
- A path-traversal guard refuses any target that resolves outside the session
  root, so a `../../etc`-style argument cannot escape.
- Symlinks are unlinked (never followed), so a link cannot redirect the wipe at
  external data.
- `--dry-run` reports exactly what would be wiped without touching anything.

---

## 7. Security invariants

- **§8.1 — Overwrite before unlink.** `recover wipe` overwrites each file with
  random data (fsynced) *before* unlinking, then removes the empty tree. The
  original bytes cannot be recovered from the filesystem.
- **§8.2 — Sensitive buffers zeroed.** Wipe overwrite buffers are zeroed
  (`fill(0)`) after flushing; cracking/decryption results live only in memory
  and are not persisted.
- **§8.3 — Offline.** No network calls anywhere.
- **§8.4 — Secrets are terminal-only.** A found password or recovered mnemonic is
  emitted to the **terminal** only and is **never** written to the log file,
  report, or returned in result objects (only booleans / non-sensitive metadata
  are returned).
