import type { Slot } from "./types.js";
import type { Store } from "./store.js";

export const ROSTER_ROLES = ["coder", "explore", "plan", "verify"] as const;

export function seedRoster(store: Store): Slot[] {
  const now = new Date().toISOString();
  for (const role of ROSTER_ROLES) store.insertSlot({ id: `slot-${role}`, name: role, role, kind: "roster", created_at: now });
  store.insertSlot({ id: "slot-operator", name: "operator", role: "operator", kind: "operator", created_at: now });
  return store.listSlots();
}