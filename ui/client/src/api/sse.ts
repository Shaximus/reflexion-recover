import { useEffect, useRef, useState } from "react";
import type { JobDTO, JobProgressDTO, JobResultDTO } from "./client";
import { authHeaders, storedToken } from "./client";

export interface JobLive {
  progress?: JobProgressDTO;
  result?: JobResultDTO;
  status?: string;
  connected: boolean;
}

export function useJobEvents(jobId: string | null, onDone?: (job: JobDTO) => void): JobLive {
  const [live, setLive] = useState<JobLive>({ connected: false });
  const esRef = useRef<EventSource | null>(null);
  useEffect(() => {
    if (jobId === null) return;
    // EventSource cannot set request headers, so a stored token rides the
    // ?token= query form the server middleware also accepts (ungated when
    // the server is loopback or tokenless — the extra param is then ignored).
    const url = new URL(`/api/jobs/${jobId}/events`, window.location.origin);
    const token = storedToken();
    if (token !== null) url.searchParams.set("token", token);
    const es = new EventSource(url.toString());
    esRef.current = es;
    setLive((s) => ({ ...s, connected: true }));
    es.addEventListener("progress", (e) => setLive((s) => ({ ...s, progress: JSON.parse((e as MessageEvent).data) })));
    es.addEventListener("result", (e) => setLive((s) => ({ ...s, result: JSON.parse((e as MessageEvent).data) })));
    es.addEventListener("done", async (e) => {
      const data = JSON.parse((e as MessageEvent).data) as { jobId: string; status: string };
      // live.status (from the event) drives the panel's terminal UI even if
      // the refetch below fails — the catch keeps that failure from becoming
      // an unhandled rejection; onDone is best-effort.
      setLive((s) => ({ ...s, status: data.status }));
      es.close();
      const job = await fetch(`/api/jobs/${data.jobId}`, { headers: authHeaders() })
        .then((r) => r.json())
        .catch(() => null) as { job: JobDTO } | null;
      if (job !== null) onDone?.(job.job);
    });
    es.onerror = () => setLive((s) => ({ ...s, connected: false }));
    return () => { es.close(); setLive({ connected: false }); };
  }, [jobId, onDone]);
  return live;
}
