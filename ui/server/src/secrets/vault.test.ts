import { describe, expect, it } from "vitest";
import { SecretVault } from "./vault.js";

describe("SecretVault", () => {
  it("stores, lists, and deletes secrets in memory", () => {
    const v = new SecretVault();
    v.set("j1", "mnemonic", "fortune balcony kiss");
    expect(v.get("j1", "mnemonic")).toBe("fortune balcony kiss");
    expect(v.listNames("j1")).toEqual(["mnemonic"]);
    v.delete("j1");
    expect(v.get("j1", "mnemonic")).toBeUndefined();
    expect(v.listNames("j1")).toEqual([]);
  });
  it("isolates jobs from each other", () => {
    const v = new SecretVault();
    v.set("j1", "password", "a");
    v.set("j2", "password", "b");
    expect(v.get("j1", "password")).toBe("a");
    expect(v.get("j2", "password")).toBe("b");
  });
});
