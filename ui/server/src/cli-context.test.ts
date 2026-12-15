import { describe, expect, it } from "vitest";
import { createQuietContext } from "./cli-context.js";

describe("createQuietContext", () => {
  it("captures output instead of writing to process.stdout", () => {
    const { ctx, drain } = createQuietContext("/tmp/sess");
    ctx.logger.report("hello sink");
    ctx.logger.reportSecret("secret-value");
    const captured = drain();
    expect(captured.join("")).toContain("hello sink");
    expect(captured.join("")).toContain("secret-value");
    expect(drain()).toEqual([]); // drain clears
  });
  it("passes sessionDir through", () => {
    const { ctx } = createQuietContext("/tmp/x");
    expect(ctx.sessionDir).toBe("/tmp/x");
  });
});
