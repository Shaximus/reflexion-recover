import { useEffect, useState } from "react";
import { getIntakeQuestions, postIntake } from "../api/client";
import type { IntakeQuestionsDTO, IntakeResultDTO, IntakeQuestionDTO } from "../api/client";
import { FormShell } from "../components/FormShell";

const NAME_RE = /^[A-Za-z0-9_-]{1,64}$/;

function CopyButton({ value }: { value: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <button
      type="button"
      className="px-2 py-0.5 text-xs border rounded hover:bg-neutral-800 shrink-0"
      onClick={() => { void navigator.clipboard.writeText(value); setCopied(true); setTimeout(() => setCopied(false), 1500); }}
    >
      {copied ? "copied" : "copy"}
    </button>
  );
}

/** Default answer per question type: input → prefilled string, confirm → boolean, list → default choice. */
function defaultValue(q: IntakeQuestionDTO): unknown {
  if (q.type === "input") return typeof q.default === "string" ? q.default : "";
  if (q.type === "confirm") return q.default === true;
  const choices = q.choices ?? [];
  if (typeof q.default === "string" && choices.includes(q.default)) return q.default;
  return choices[0] ?? "";
}

function QuestionField({
  q,
  value,
  onChange,
}: {
  q: IntakeQuestionDTO;
  value: unknown;
  onChange: (v: unknown) => void;
}) {
  const inputCls = "w-full bg-neutral-900 border border-neutral-700 rounded px-2 py-1 text-sm font-mono";
  // Question names are identifier-safe tokens (src/intake/questions.ts), so
  // they double as HTML ids; the question message is the field's label.
  // Confirm exception: the wrapping <label> below is the checkbox's one
  // accessible-name source — a htmlFor here would concatenate onto it.
  const fieldId = `intake-${q.name}`;
  return (
    <div className="space-y-1">
      <label htmlFor={q.type === "confirm" ? undefined : fieldId} className="text-sm text-slate-200">{q.message}</label>
      {q.help !== undefined && <div className="text-xs text-slate-400">{q.help}</div>}
      {q.type === "input" && (
        <input
          id={fieldId}
          className={inputCls}
          type="text"
          value={typeof value === "string" ? value : ""}
          onChange={(e) => onChange(e.target.value)}
        />
      )}
      {q.type === "confirm" && (
        <label className="flex items-center gap-2 text-sm">
          <input
            id={fieldId}
            type="checkbox"
            checked={value === true}
            onChange={(e) => onChange(e.target.checked)}
          />
          yes
        </label>
      )}
      {q.type === "list" && (
        <select
          id={fieldId}
          className="bg-neutral-900 border border-neutral-700 rounded px-2 py-1 text-sm"
          value={typeof value === "string" ? value : ""}
          onChange={(e) => onChange(e.target.value)}
        >
          {(q.choices ?? []).map((c) => (
            <option key={c} value={c}>{c}</option>
          ))}
        </select>
      )}
    </div>
  );
}

/**
 * Intake page: dynamic interview form built from GET /api/intake/questions.
 * Sections follow the response's categories order; each question renders per
 * its type (input/confirm/list). Submit posts the answer map keyed by question
 * name; the success card shows the written profile path (copyable) and the
 * engine's report lines.
 */
export function IntakePage() {
  const [payload, setPayload] = useState<IntakeQuestionsDTO | null>(null);
  const [answers, setAnswers] = useState<Record<string, unknown>>({});
  const [profileName, setProfileName] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<IntakeResultDTO | null>(null);

  useEffect(() => {
    let cancelled = false;
    getIntakeQuestions()
      .then((p) => {
        if (cancelled) return;
        setPayload(p);
        const initial: Record<string, unknown> = {};
        for (const q of p.questions) initial[q.name] = defaultValue(q);
        setAnswers(initial);
      })
      .catch((e) => { if (!cancelled) setError(e instanceof Error ? e.message : String(e)); });
    return () => { cancelled = true; };
  }, []);

  const submit = async () => {
    const name = profileName.trim();
    if (name.length > 0 && !NAME_RE.test(name)) {
      setError("profile name must match ^[A-Za-z0-9_-]{1,64}$");
      return;
    }
    setBusy(true);
    setError(null);
    setResult(null);
    try {
      const res = await postIntake(answers, name.length > 0 ? name : undefined);
      setResult(res);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  if (payload === null) {
    return (
      <div className="space-y-3 p-4">
        {error !== null && <div role="alert" className="text-sm text-red-400">{error}</div>}
        <div className="text-sm text-slate-400">loading questions…</div>
      </div>
    );
  }

  return (
    <div className="space-y-6 p-4 max-w-3xl">
      <FormShell
        title="Password profile intake"
        error={error}
        submitLabel={busy ? "building…" : "build profile"}
        onSubmit={() => void submit()}
      >
        {payload.categories.map((cat) => {
          const questions = payload.questions.filter((q) => q.category === cat.id);
          if (questions.length === 0) return null;
          return (
            <section key={cat.id} className="space-y-3 border border-neutral-800 rounded p-3">
              <h3 className="text-sm font-semibold text-slate-200">{cat.title}</h3>
              {questions.map((q) => (
                <QuestionField
                  key={q.name}
                  q={q}
                  value={answers[q.name]}
                  onChange={(v) => setAnswers((a) => ({ ...a, [q.name]: v }))}
                />
              ))}
            </section>
          );
        })}
        <div className="space-y-1">
          <label htmlFor="intake-profile-name" className="text-sm text-slate-200">Profile name (optional):</label>
          <input
            id="intake-profile-name"
            className="w-full bg-neutral-900 border border-neutral-700 rounded px-2 py-1 text-sm font-mono"
            placeholder="profile (default)"
            value={profileName}
            onChange={(e) => setProfileName(e.target.value)}
          />
          <div className="text-xs text-slate-400">letters, digits, "-" and "_" only, max 64 characters (pattern: <span className="font-mono">{"^[A-Za-z0-9_-]{1,64}$"}</span>)</div>
        </div>
      </FormShell>

      {result !== null && (
        <section className="space-y-2 border border-emerald-700 rounded p-3">
          <h3 className="text-sm font-semibold text-emerald-400">profile written</h3>
          <div className="flex items-center gap-2 font-mono text-sm">
            <span className="text-slate-400 shrink-0">profile:</span>
            <span className="break-all">{result.output}</span>
            <CopyButton value={result.output} />
          </div>
          {result.reportLines.length > 0 && (
            <pre className="bg-neutral-900 border border-neutral-800 rounded p-2 text-xs font-mono whitespace-pre-wrap break-all">{result.reportLines.join("\n")}</pre>
          )}
        </section>
      )}
    </div>
  );
}
