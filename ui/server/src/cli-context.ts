import { Writable } from "node:stream";
import { createContext, type CliContext } from "../../../src/cli/context.js";

/**
 * A CliContext whose terminal sink is an in-memory capture stream — server
 * adapters run CLI command functions WITHOUT polluting the server's stdout.
 * reportSecret/report lines land in the buffer; adapters discard it unless a
 * surface explicitly needs the captured text (reportLines come from results).
 */
export function createQuietContext(sessionDir: string | null): {
  ctx: CliContext;
  drain(): string[];
} {
  const chunks: string[] = [];
  const sink = new Writable({
    write(chunk, _enc, cb) {
      chunks.push(chunk.toString());
      cb();
    },
  });
  // createContext normalizes with `?? null`, so undefined here yields the same
  // context the brief's `null` literals would — CliGlobalOpts is string|undefined.
  const ctx = createContext({ verbose: false, logFile: undefined, sessionDir: sessionDir ?? undefined }, sink);
  return {
    ctx,
    drain(): string[] {
      const out = chunks.slice();
      chunks.length = 0;
      return out;
    },
  };
}
