import { JobsPage } from "./pages/JobsPage";

export default function App() {
  return (
    <div className="min-h-screen bg-neutral-950 text-slate-100">
      <header className="border-b border-neutral-800 px-4 py-3 font-semibold">
        reflexion-recover — operator UI
      </header>
      <JobsPage />
    </div>
  );
}
