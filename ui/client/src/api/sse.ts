import { useEffect, useRef, useState } from "react";
import type { JobDTO, JobProgressDTO, JobResultDTO } from "./client";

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
    const es = new EventSource(`/api/jobs/${jobId}/events`);
    esRef.current = es;
    setLive((s) => ({ ...s, connected: true }));
    es.addEventListener("progress", (e) => setLive((s) => ({ ...s, progress: JSON.parse((e as MessageEvent).data) })));
    es.addEventListener("result", (e) => setLive((s) => ({ ...s, result: JSON.parse((e as MessageEvent).data) })));
    es.addEventListener("done", async (e) => {
      const data = JSON.parse((e as MessageEvent).data) as { jobId: string; status: string };
      setLive((s) => ({ ...s, status: data.status }));
      es.close();
      const job = await fetch(`/api/jobs/${data.jobId}`).then((r) => r.json()) as { job: JobDTO };
      onDone?.(job.job);
    });
    es.onerror = () => setLive((s) => ({ ...s, connected: false }));
    return () => { es.close(); setLive({ connected: false }); };
  }, [jobId, onDone]);
  return live;
}
