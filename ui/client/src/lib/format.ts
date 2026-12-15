// Shared client display helpers. humanBytes was extracted verbatim from the
// duplicated local copies in OutputDirBrowser.tsx and WipePage.tsx (T5).

export function humanBytes(n: number): string {
  const units = ["B", "KB", "MB", "GB", "TB"];
  let v = n;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) { v /= 1024; i += 1; }
  return `${i === 0 ? v : v.toFixed(1)} ${units[i] ?? ""}`.trim();
}
