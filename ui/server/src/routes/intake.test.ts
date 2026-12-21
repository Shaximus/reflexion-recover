import { describe, expect, it, beforeEach } from "vitest";
import { existsSync, mkdtempSync, readdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Hono } from "hono";
import { loadConfig } from "../config.js";
import { intakeRoutes } from "./intake.js";
import { CATEGORY_ORDER, CATEGORY_TITLES, QUESTION_BANK, type Question } from "../../../../src/intake/questions.js";

let cfg: ReturnType<typeof loadConfig>;
let app: Hono;

beforeEach(() => {
  cfg = loadConfig({ token: null, sessionDir: mkdtempSync(join(tmpdir(), "ui-intake-sess-")) });
  app = new Hono();
  app.route("/", intakeRoutes(cfg));
});

/** Pick three real questions at runtime — one of each type if available. */
function pickAnswers(questions: Question[]): Record<string, unknown> {
  const byType = new Map<string, Question>();
  for (const q of questions) {
    if (!byType.has(q.type)) byType.set(q.type, q);
  }
  const answers: Record<string, unknown> = {};
  for (const q of Array.from(byType.values()).slice(0, 3)) {
    if (q.type === "input") answers[q.name] = "test";
    else if (q.type === "confirm") answers[q.name] = true;
    else answers[q.name] = q.choices?.[0];
  }
  return answers;
}

async function postIntake(body: unknown) {
  return app.request("/api/intake", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body),
  });
}

describe("GET /api/intake/questions", () => {
  it("returns the full bank grouped by category", async () => {
    const res = await app.request("/api/intake/questions");
    expect(res.status).toBe(200);
    const body = (await res.json()) as {
      categories: { id: string; title: string }[];
      questions: Question[];
    };
    expect(body.categories).toEqual(
      CATEGORY_ORDER.map((id) => ({ id, title: CATEGORY_TITLES[id] }))
    );
    expect(body.questions.length).toBe(QUESTION_BANK.length);
    for (const q of body.questions) {
      expect(q).toHaveProperty("category");
      expect(q).toHaveProperty("type");
      expect(q).toHaveProperty("name");
      expect(q).toHaveProperty("message");
    }
  });
});

describe("POST /api/intake", () => {
  it("builds a profile from real bank answers", async () => {
    const qRes = await app.request("/api/intake/questions");
    const bank = (await qRes.json()) as { questions: Question[] };
    const answers = pickAnswers(bank.questions);
    expect(Object.keys(answers).length).toBeGreaterThan(0);

    const res = await postIntake({ answers, name: "smoke" });
    expect(res.status).toBe(200);
    const body = (await res.json()) as {
      ok: boolean;
      output: string;
      profile: unknown;
      reportLines: string[];
    };
    expect(body.ok).toBe(true);
    expect(typeof body.profile).toBe("object");
    expect(body.profile).not.toBeNull();
    expect(Array.isArray(body.reportLines)).toBe(true);

    const profilesDir = join(cfg.sessionDir, "ui", "profiles");
    expect(body.output.startsWith(profilesDir)).toBe(true);
    expect(existsSync(body.output)).toBe(true);

    const answersDir = join(cfg.sessionDir, "ui", "intake-answers");
    const answerFiles = readdirSync(answersDir);
    expect(answerFiles.some((f) => f.startsWith("answers-") && f.endsWith(".json"))).toBe(true);
  });

  it("rejects a bad name with 400", async () => {
    const res = await postIntake({ answers: { clientAlias: "test" }, name: "../escape" });
    expect(res.status).toBe(400);
    const body = (await res.json()) as { error: { code: string; message: string } };
    expect(body.error.code).toBe("bad-request");
    expect(body.error.message).toBe("invalid params");
  });
});

describe("GET /api/profiles", () => {
  it("lists the profile built by the POST endpoint", async () => {
    const qRes = await app.request("/api/intake/questions");
    const bank = (await qRes.json()) as { questions: Question[] };
    const postRes = await postIntake({ answers: pickAnswers(bank.questions), name: "smoke" });
    expect(postRes.status).toBe(200);

    const res = await app.request("/api/profiles");
    expect(res.status).toBe(200);
    const body = (await res.json()) as {
      profiles: { name: string; path: string; modifiedMs: number; sizeBytes: number }[];
    };
    expect(body.profiles.length).toBe(1);
    const p = body.profiles[0]!;
    expect(p.name).toMatch(/^smoke-\d+\.json$/);
    expect(p.path).toBe(join(cfg.sessionDir, "ui", "profiles", p.name));
    expect(typeof p.modifiedMs).toBe("number");
    expect(p.sizeBytes).toBeGreaterThan(0);
  });
});
