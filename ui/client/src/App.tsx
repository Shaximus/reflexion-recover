import { useEffect, useState } from "react";
import { getManifest, onUnauthorized } from "./api/client";
import type { ManifestCommandDTO } from "./api/client";
import { TokenGate } from "./components/TokenGate";
import { DashboardPage } from "./pages/DashboardPage";
import { JobsPage } from "./pages/JobsPage";
import { IntakePage } from "./pages/IntakePage";
import { IdentifyPage } from "./pages/IdentifyPage";
import { CrackPage } from "./pages/CrackPage";
import { PassphraseCrackPage } from "./pages/PassphraseCrackPage";
import { BrainCrackPage } from "./pages/BrainCrackPage";
import { KeyForensicsPage } from "./pages/KeyForensicsPage";
import { PathScanPage } from "./pages/PathScanPage";
import { SolanaPage } from "./pages/SolanaPage";
import { ArtifactsPage } from "./pages/ArtifactsPage";
import { ForensicsPage } from "./pages/ForensicsPage";
import { DecryptPage } from "./pages/DecryptPage";
import { ReportPage } from "./pages/ReportPage";
import { WipePage } from "./pages/WipePage";
import { AgentOpsPage } from "./pages/AgentOpsPage";
import { XRayPage } from "./pages/XRayPage";

/**
 * App shell: manifest-driven sidebar (Dashboard | Jobs | one entry per
 * manifest command) + content switch. View state via React state — no router
 * dependency. The manifest is fetched on mount; on failure the sidebar shows
 * Dashboard | Jobs only plus a warning line.
 *
 * Every manifest command has a page: M3 Task 5 added passphrase-crack,
 * brain-crack and key-forensics; Task 6 added path-scan, solana, artifacts
 * and forensics — full 14-command parity.
 */
export default function App() {
  const [view, setView] = useState<string>("dashboard");
  const [selectedJobId, setSelectedJobId] = useState<string | null>(null);
  const [commands, setCommands] = useState<ManifestCommandDTO[]>([]);
  const [manifestFailed, setManifestFailed] = useState(false);
  // M4 T2: a 401 from any api<T> call swaps the shell for the TokenGate.
  const [gated, setGated] = useState(false);
  useEffect(() => onUnauthorized(() => setGated(true)), []);

  useEffect(() => {
    let cancelled = false;
    getManifest()
      .then(({ commands: list }) => { if (!cancelled) setCommands(list); })
      .catch(() => { if (!cancelled) setManifestFailed(true); });
    return () => { cancelled = true; };
  }, []);

  // seed-recover's launcher lives on the Jobs page (M1), so its entry routes there.
  const openCommand = (id: string) => setView(id === "seed-recover" ? "jobs" : id);
  const openJob = (jobId: string) => { setSelectedJobId(jobId); setView("jobs"); };

  const navItem = (key: string, label: string, active: boolean, onClick: () => void) => (
    <button
      aria-current={active ? "page" : undefined}
      className={`w-full text-left px-3 py-1.5 text-sm rounded ${active ? "bg-neutral-800 text-slate-100" : "text-slate-300 hover:bg-neutral-900"}`}
      onClick={onClick}
    >
      {label}
    </button>
  );

  const renderView = () => {
    switch (view) {
      case "dashboard":
        return <DashboardPage commands={commands} onOpenCommand={openCommand} onOpenJob={openJob} />;
      case "jobs":
        return <JobsPage initialSelectedJobId={selectedJobId ?? undefined} />;
      case "intake":
        return <IntakePage />;
      case "identify":
        return <IdentifyPage />;
      case "crack":
        return <CrackPage />;
      case "passphrase-crack":
        return <PassphraseCrackPage />;
      case "brain-crack":
        return <BrainCrackPage />;
      case "key-forensics":
        return <KeyForensicsPage />;
      case "path-scan":
        return <PathScanPage />;
      case "solana":
        return <SolanaPage />;
      case "artifacts":
        return <ArtifactsPage />;
      case "forensics":
        return <ForensicsPage />;
      case "decrypt":
        return <DecryptPage />;
      case "report":
        return <ReportPage />;
      case "wipe":
        return <WipePage />;
      case "agent-ops":
        return <AgentOpsPage />;
      case "xray":
        return <XRayPage />;
      default:
        // Manifest-driven Network X-Ray workflow entries (xray-<workflow-id>).
        if (view.startsWith("xray-")) return <XRayPage initialWorkflow={view.slice("xray-".length)} />;
        return null;
    }
  };

  return (
    <div className="min-h-screen bg-neutral-950 text-slate-100">
      {gated ? (
        <TokenGate />
      ) : (
      <>
      <header className="border-b border-neutral-800 px-4 py-3 font-semibold">
        reflexion-recover — operator UI
      </header>
      <div className="flex items-start">
        <aside className="w-52 shrink-0 border-r border-neutral-800 p-2 space-y-1">
          {navItem("dashboard", "Dashboard", view === "dashboard", () => setView("dashboard"))}
          {navItem("jobs", "Jobs", view === "jobs", () => { setSelectedJobId(null); setView("jobs"); })}
          {commands.length > 0 && (
            <div className="pt-2 mt-2 border-t border-neutral-800 space-y-1">
              {commands.map((c, i) => {
                const prev = i > 0 ? commands[i - 1] : undefined;
                const header = c.group !== undefined && c.group !== prev?.group && (
                  <div key={`group-${c.group}`} className="pt-2 px-1 text-[10px] uppercase tracking-wide text-neutral-500">
                    {c.group}
                  </div>
                );
                return (
                  <div key={c.id} className="space-y-1">
                    {header}
                    {navItem(c.id, c.label, view === c.id, () => openCommand(c.id))}
                  </div>
                );
              })}
            </div>
          )}
          {manifestFailed && (
            <div className="pt-2 text-xs text-amber-500">manifest unavailable — command list hidden</div>
          )}
        </aside>
        <main className="flex-1 min-w-0">{renderView()}</main>
      </div>
      </>
      )}
    </div>
  );
}
