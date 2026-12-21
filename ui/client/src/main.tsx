import { createRoot } from "react-dom/client";
import App from "./App";
import { initTokenFromMeta, initTokenFromUrl } from "./api/client";
import "./index.css";

// M4 T2: capture any ?token= from the URL into sessionStorage and strip it
// before the first render (App's manifest fetch runs right after mount).
initTokenFromMeta();
initTokenFromUrl();

createRoot(document.getElementById("root") as HTMLElement).render(<App />);
