// Shared job-status badge palette. Single source of truth: DashboardPage,
// JobsPage, CrackPage and WipePage all import from here so the colors cannot
// drift between pages.
export const STATUS_COLOR: Record<string, string> = {
  queued: "bg-slate-700",
  running: "bg-blue-600",
  found: "bg-emerald-600",
  "not-found": "bg-amber-600",
  failed: "bg-red-600",
  cancelled: "bg-slate-500",
  interrupted: "bg-slate-500",
};
