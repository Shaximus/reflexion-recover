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

---

## 8. Operator UI

A local web app that operates the same engines in a browser, with **full
14-command parity** plus a dashboard and a jobs view. All of §4 and §7 apply
unchanged — the sections above remain the authority for the underlying
semantics (pipeline §2, report §5, wipe §6); this section covers only what is
UI-specific.

Quick start and the full environment-variable table are in the README
(*Operator UI*). In short:

```bash
npm run ui:build
npm run ui:start    # http://127.0.0.1:4310
```

### Dashboard

Shows session info (server health, uptime), active jobs with status, and
recent results, with links that jump to the matching command page or job.

### Pipeline pages

The §2 pipeline is mirrored page-for-page:

- **intake** — the questionnaire as a form; the profile is copyable at the end.
- **identify** — wallet-file identification with the same confidence scoring.
- **crack** — targeted cracking with a **live tested-candidate counter** over
  SSE and a **cancel** button.
- **decrypt** — independent re-derivation / confirmation against the expected address.
- **report** — generates the same Markdown + `.enc` deliverable (§5).
- **wipe** — **preview first** (a dry-run manifest of what would be destroyed),
  then an explicit confirm checkbox before the real overwrite-before-unlink (§6).

### Recovery suite pages

The recovery-suite commands each have a page: **passphrase-crack**,
**brain-crack**, **key-forensics** (wif-repair, xprv-repair, nonce-reuse and
bip85 modes — the two repair modes run async now: live `examined` counters
stream during the job and the job is cancellable), **artifacts**, **forensics**
(disk-image carve), **solana**, and **path-scan**. **seed-recover** is
launched from the Jobs page.

### Jobs & live progress

Long-running commands run as jobs on the Jobs page, streamed over SSE. Live
counters appear where the engines compute them (crack, passphrase-crack,
brain-crack, key-forensics, seed-recover); artifacts and forensics have no
progress hooks and ship counter-free. The key-forensics repair modes
(wif-repair, xprv-repair) stream live `examined` counters during the job.
Cancel is available only where the engine supports it — crack, seed-recover,
and key-forensics; every other job runs to completion. Progress events carry
**counts only**, never candidate strings.

### Secrets discipline in the UI

- Recovered secrets are shown **masked** with reveal/copy buttons, held in a
  **server-memory vault** for the job's lifetime, and lost on restart — nothing
  is persisted.
- Responses that can carry a secret are served with `Cache-Control: no-store`.
- **artifacts** and **forensics** are the documented exceptions: those commands
  write results as **bare files** into the output directory (defaulting under
  the session dir). The pages flag this with a ⚠ warning — files on disk are
  yours to wipe (§6) like any other session data.

### Token authentication (always on)

Every `/api/*` route except `/api/health`, and the terminal websocket, require the per-boot token,
loopback included. Open the UI with the token in the URL fragment (never sent to the server; the page strips it):
`printf '%s\n' "http://127.0.0.1:4310/#token=$(cat ~/.reflexion-recover/ui-token)"`, then open that URL (the server prints
this command at startup). Scripts read `~/.reflexion-recover/ui-token` and send `Authorization: Bearer <token>`. When you
expose the UI on a LAN or Tailscale (`UI_HOST` non-loopback), also set `UI_ALLOWED_HOSTS`; the app prompts for the token on
first 401 (paste it, or set a fixed `UI_TOKEN`). The static shell stays ungated so the prompt has something to render.
`UI_INJECT_TOKEN=1` embeds the token in the page on loopback binds: single-user machines only, since any local process can
read it from `GET /`. See the README "Authentication" section for the full list of guards.
