# Recovery Report — {{clientAlias}}

> Reference template (guide §5.8). The generator builds the report
> programmatically for determinism; this file documents the canonical structure
> and is kept in sync with `src/report/generator.ts#renderMarkdown`.
>
> **The recovered credentials are NOT in this document.** They are encrypted
> behind a password the client chose, in the attached `recovery-credentials.enc`
> / `.pdf`. A found password or mnemonic is never written to any report or log
> (guide §8.4).

- **Session:** `{{sessionId}}`
- **Generated:** {{generatedAt}}
- **Wallet type:** {{walletType}}
- **Status:** {{status}}

## Executive summary

{{executiveSummary}}

## How we worked (non-technical)

We profiled your password habits (names, words, number and delimiter patterns)
and generated a targeted candidate list — not a blind full-space brute force.
Each candidate was cryptographically verified against your wallet's own
key-derivation function (offline, on this machine), and every match was
independently re-derived to a wallet address that you provided, so a wrong
answer can never reach you. No network was used at any point.

## Verification

{{verificationProof}}

## Recovered credentials

Your recovered credentials (password / mnemonic / keys) are **encrypted in the
attached `.enc` (and `.pdf`) files, protected by a password you chose.** They
are not included here in plain text — by design, so a copy of this report can
never leak the secret.

## Recommended next steps

- {{recommendation.1}}
- {{recommendation.2}}
- {{recommendation.3}}

## Fee

- Recovered value: {{recoveredValue}}
- Rate: {{percentage}}% of recovered value, minimum {{minimumFee}}
- **Total fee: {{totalFee}}**

## Audit trail

- Candidates tested: {{candidatesTested}}
- Throughput: {{throughput}} cand/s
- Elapsed: {{elapsedMs}}s
- Started: {{startTime}}
- Finished: {{endTime}}

---

> This report was generated offline. No network was used. Client data never left
> the machine. A found password or mnemonic is never written to this document.
