// Real-time terminal progress renderer for the cracker.
//
// OFFLINE ONLY: this module performs NO network calls.
//
// The renderer has two modes:
//   - interactive (stdout is a TTY): redraw a single line in place using ANSI
//     carriage-return / clear-line, updating the bar, throughput, and ETA live.
//   - non-interactive (a pipe / captured test): do NOT spam intermediate output;
//     emit a single plain summary line on finish(). This degrades gracefully so
//     that piping or vitest capture stays clean.

export interface ProgressSnapshot {
  /** Number of candidates verified so far (cumulative across the run). */
  candidatesTested: number;
  /** Current wall-clock time in ms (defaults to Date.now()). */
  nowMs: number;
  /** The cracked password, once found (drives the final status only). */
  password: string | null;
}

interface ProgressRendererOptions {
  /** Estimated candidate count from the profile estimator; may be null/unknown. */
  estimatedTotal?: number | null;
  /** Force interactivity (defaults to `process.stdout.isTTY === true`). */
  interactive?: boolean;
  /** Sink to write to (defaults to process.stdout). Injectable for tests. */
  out?: NodeJS.WriteStream;
}

const CLR_LINE = "\x1b[2K";
const CR = "\r";
const BAR_WIDTH = 24;

function formatDuration(seconds: number): string {
  if (!Number.isFinite(seconds) || seconds < 0) return "n/a";
  if (seconds < 60) return `${seconds.toFixed(1)}s`;
  const minutes = Math.floor(seconds / 60);
  const rem = seconds - minutes * 60;
  return `${minutes}m ${Math.round(rem)}s`;
}

export class ProgressRenderer {
  private readonly out: NodeJS.WriteStream;
  private readonly interactive: boolean;
  private readonly estimatedTotal: number | null;
  private readonly startMs: number;
  private drawnBar = false;

  constructor(opts: ProgressRendererOptions = {}) {
    this.out = opts.out ?? process.stdout;
    this.interactive =
      opts.interactive ?? (process.stdout.isTTY === true);
    this.estimatedTotal =
      opts.estimatedTotal !== undefined && opts.estimatedTotal !== null
        ? opts.estimatedTotal
        : null;
    this.startMs = Date.now();
  }

  /** Update the on-screen progress. No-ops when non-interactive. */
  update(snapshot: ProgressSnapshot): void {
    if (this.interactive) {
      this.drawBar(snapshot);
    }
  }

  /**
   * Finalize the display. Clears the bar (interactive) and prints a single
   * plain summary line so the outcome is visible even in non-TTY contexts.
   */
  finish(snapshot: ProgressSnapshot, opts: { found: boolean }): void {
    if (this.interactive && this.drawnBar) {
      this.out.write(CR + CLR_LINE);
    }
    const elapsedSec = (snapshot.nowMs - this.startMs) / 1000;
    const throughput = elapsedSec > 0 ? snapshot.candidatesTested / elapsedSec : 0;
    const summary = opts.found
      ? `[recover] FOUND after ${snapshot.candidatesTested} candidate(s) tested — ${throughput.toFixed(0)} cand/s in ${formatDuration(elapsedSec)}`
      : `[recover] not recovered — ${snapshot.candidatesTested} candidate(s) tested, ${throughput.toFixed(0)} cand/s in ${formatDuration(elapsedSec)}`;
    this.out.write(summary + "\n");
  }

  private drawBar(snapshot: ProgressSnapshot): void {
    const total = this.estimatedTotal;
    let bar: string;
    if (total !== null && total > 0) {
      const frac = Math.min(1, snapshot.candidatesTested / total);
      const filled = Math.round(frac * BAR_WIDTH);
      const pct = Math.round(frac * 100);
      bar = `[${"#".repeat(filled)}${"-".repeat(BAR_WIDTH - filled)}] ${pct}%`;
    } else {
      bar = `[${"-".repeat(BAR_WIDTH)}]`;
    }

    const elapsedSec = (snapshot.nowMs - this.startMs) / 1000;
    const throughput = elapsedSec > 0 ? snapshot.candidatesTested / elapsedSec : 0;
    let etaPart = "";
    if (total !== null && total > 0 && throughput > 0) {
      const remaining = total - snapshot.candidatesTested;
      if (remaining > 0) {
        etaPart = ` ETA ${formatDuration(remaining / throughput)}`;
      }
    }

    const line =
      CR +
      CLR_LINE +
      `cracking ${bar} ${snapshot.candidatesTested} tested  ` +
      `${throughput.toFixed(0)} cand/s${etaPart}`;
    this.out.write(line);
    this.drawnBar = true;
  }
}
