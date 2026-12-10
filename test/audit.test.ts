// The audit watch (../audit.ts) on injected calls and a Host with an in-memory `meta` table and a captured owner DM.
import { beforeEach, describe, expect, it, vi } from "vitest";
import { auditRun, botOf, idGt, type AuditCalls } from "../audit.ts";
import { GitHubError, GitHubNoAccess } from "../client.ts";
import type { Host, HostState } from "../channel-contract.ts";
import plugin from "../index.ts";

const BOT = "kittu-bot";
const route = (repo: string) => ({ name: "r", workspace: "w", team: "T", kind: "fake", repo });
let meta: Map<string, string>;
let dms: string[];
let logs: string[];
let state: HostState | null;
let events: () => unknown; // the answer of the events call
let activity: Record<string, () => unknown>; // per repository
let calls: { repo: string; path: string }[];

const host = (): Host =>
  ({
    sql: {
      exec(q: string, ...p: unknown[]) {
        if (q.startsWith("SELECT value FROM meta")) return { toArray: () => (meta.has(String(p[0])) ? [{ value: meta.get(String(p[0])) }] : []) };
        if (q.startsWith("INSERT OR REPLACE INTO meta")) meta.set(String(p[0]), String(p[1]));
        else throw new Error("unexpected sql");
        return { toArray: () => [] };
      },
    },
    config: async () => state,
    now: () => 1,
    dm: async (t: string) => void dms.push(t),
  }) as unknown as Host;

const api: AuditCalls = {
  async get(repo, path) {
    calls.push({ repo, path });
    if (path.startsWith("/users/")) return events();
    const m = /^\/repos\/([^/]+\/[^/]+)\/activity/.exec(path)!;
    return (activity[m[1]] ?? (() => []))();
  },
};
const ev = (id: string, repo: string, type = "PushEvent") => ({ id, type, repo: { name: repo } });
const act = (id: number, ref: unknown = "refs/heads/main", login = BOT) => ({ id, activity_type: "push", ref, actor: { login } });
const last = () => JSON.parse(logs.at(-1)!);
const run = () => auditRun(host(), api, BOT);

beforeEach(() => {
  meta = new Map();
  dms = [];
  logs = [];
  calls = [];
  state = { workspaces: [], routes: [route("Acme/Kittu"), route("acme/other")] };
  events = () => [];
  activity = {};
  vi.spyOn(console, "log").mockImplementation((l: string) => void logs.push(l));
});

describe("ready and setting", () => {
  const w = plugin.watches!.find((x) => x.name === "audit")!;
  const base = { GITHUB_APP_ID: "7", GITHUB_APP_PRIVATE_KEY: "pem" };
  it("is a 60 min watch that is not run at start, and declares its var", () => {
    expect(w.everyMs).toBe(3_600_000);
    expect(w.afterStart).toBeFalsy();
    expect(plugin.vars).toContain("GITHUB_BOT_LOGIN");
  });
  it("is ready only with the App and a well-formed login", () => {
    const r = (e: Record<string, string>) => w.ready({} as Host, e as never);
    expect(r({ ...base })).toBe(false);
    expect(r({ ...base, GITHUB_BOT_LOGIN: "kittu-bot" })).toBe(true);
    expect(r({ GITHUB_BOT_LOGIN: "kittu-bot" })).toBe(false);
    for (const bad of ["-bad", "bad-", "a b", "a/b", "", "x".repeat(40), "a_b"]) expect(r({ ...base, GITHUB_BOT_LOGIN: bad })).toBe(false);
    expect(botOf({ GITHUB_BOT_LOGIN: "a" } as never)).toBe("a");
    expect(botOf({} as never)).toBeNull();
    for (const v of ["REPLACE", "REPLACE_ME", "REPLACEME"]) expect(botOf({ GITHUB_BOT_LOGIN: v } as never)).toBeNull();
  });
});

describe("no routes", () => {
  it("makes no call and writes nothing, with one wait line", async () => {
    for (const s of [null, { workspaces: [], routes: [] }] as (HostState | null)[]) {
      state = s;
      await run();
    }
    expect(calls).toEqual([]);
    expect(meta.size).toBe(0);
    expect(logs).toEqual(Array(2).fill(JSON.stringify({ app: "audit-wait", reason: "no-routes" })));
  });
});

describe("baseline", () => {
  it("stores the newest ids and reports nothing, history never", async () => {
    events = () => [ev("5", "x/y"), ev("9", "x/z")];
    activity["acme/kittu"] = () => [act(30), act(40)];
    await run();
    expect(dms).toEqual([]);
    expect(meta.get("audit:events")).toBe("9");
    expect(meta.get("audit:push:acme/kittu")).toBe("40");
    expect(meta.get("audit:push:acme/other")).toBe("0");
    await run(); // same data: nothing new
    expect(dms).toEqual([]);
  });
  it("stores 0 when there are no events", async () => {
    await run();
    expect(meta.get("audit:events")).toBe("0");
  });
});

describe("events", () => {
  beforeEach(async () => {
    events = () => [ev("10", "x/y")];
    await run();
  });
  it("a new event in a routed repository or its fork is no finding", async () => {
    events = () => [ev("12", "Acme/Kittu"), ev("11", `${BOT}/kittu`), ev("13", "KITTU-BOT/Other", "ForkEvent")];
    await run();
    expect(dms).toEqual([]);
    expect(meta.get("audit:events")).toBe("13");
  });
  it("a new event elsewhere sends one DM, and the same data sends none again", async () => {
    events = () => [ev("11", "evil/repo", "CreateEvent"), ev("10", "x/y")];
    await run();
    expect(dms).toHaveLength(1);
    expect(dms[0]).toContain(BOT);
    expect(dms[0]).toContain("CreateEvent evil/repo");
    await run();
    expect(dms).toHaveLength(1);
  });
  it("uses the first routed repository's token for events, the next when it has no installation", async () => {
    let first = true;
    const calls2: string[] = [];
    const a: AuditCalls = { get: async (repo, path) => { calls2.push(repo); if (path.startsWith("/users/") && repo === "acme/kittu" && first) { first = false; throw new GitHubNoAccess(); } return []; } };
    await auditRun(host(), a, BOT);
    expect(calls2.slice(0, 2)).toEqual(["acme/kittu", "acme/other"]);
  });
  it("compares ids as numbers of any length, not as JS numbers or strings", async () => {
    expect(idGt("10", "9")).toBe(true);
    expect(idGt("9", "10")).toBe(false);
    expect(idGt("9007199254740993", "9007199254740992")).toBe(true);
    expect(idGt("5", "5")).toBe(false);
    meta.set("audit:events", "9");
    events = () => [ev("10", "evil/r")];
    await run();
    expect(dms).toHaveLength(1);
  });
});

describe("push by the bot", () => {
  beforeEach(async () => {
    activity["acme/kittu"] = () => [act(5)];
    await run();
  });
  it("an entry newer than the repository's mark is a finding, once", async () => {
    activity["acme/kittu"] = () => [act(6), act(5)];
    await run();
    expect(dms).toHaveLength(1);
    expect(dms[0]).toContain("push acme/kittu");
    await run();
    expect(dms).toHaveLength(1);
    expect(calls.at(-1)!.path).toBe(`/repos/acme/other/activity?actor=${BOT}&time_period=day&per_page=100`);
  });
});

describe("one DM per run", () => {
  it("counts everything and lists at most 5", async () => {
    await run();
    events = () => Array.from({ length: 6 }, (_, i) => ev(String(i + 1), `evil/r${i}`));
    activity["acme/other"] = () => [act(1), act(2)];
    await run();
    expect(dms).toHaveLength(1);
    expect(dms[0]).toContain("8");
    expect(dms[0].match(/ evil\/r\d|push acme\/other/g)).toHaveLength(5);
  });
  it("caps the repositories asked at 10 and asks each once", async () => {
    state = { workspaces: [], routes: [route("o/r0"), route("O/R0"), ...Array.from({ length: 11 }, (_, i) => route(`o/r${i + 1}`))] };
    await run();
    const paths = calls.filter((c) => c.path.includes("/activity")).map((c) => c.path);
    expect(paths).toHaveLength(10);
    expect(new Set(paths).size).toBe(10);
  });
});

describe("a read that fails is no finding", () => {
  const cases: [string, () => unknown][] = [
    ["a throw", () => { throw new TypeError("over budget"); }],
    ["a 403", () => { throw new GitHubError(403); }],
    ["a 500", () => { throw new GitHubError(500); }],
    ["a body that is no array", () => ({ message: "x" })],
  ];
  for (const [name, fail] of cases)
    it(`${name} leaves the marks and sends nothing; the other call still runs`, async () => {
      events = () => [ev("10", "x/y")];
      activity["acme/kittu"] = () => [act(5)];
      await run(); // baseline
      const before = new Map(meta);
      events = fail;
      activity["acme/kittu"] = () => [act(6)];
      await run();
      expect(meta.get("audit:events")).toBe(before.get("audit:events"));
      expect(dms).toHaveLength(1); // the push found by the call that worked
      expect(dms[0]).toContain("push acme/kittu");
      expect(logs.some((l) => l.includes('"outcome":"read-failed"'))).toBe(true);
      // and the reverse: activity fails, events works
      dms.length = 0;
      events = () => [ev("11", "evil/r")];
      activity["acme/kittu"] = fail;
      const m5 = meta.get("audit:push:acme/kittu");
      await run();
      expect(meta.get("audit:push:acme/kittu")).toBe(m5);
      expect(dms).toHaveLength(1);
      expect(dms[0]).toContain("evil/r");
    });
  it("logs the status only", async () => {
    events = () => { throw new GitHubError(403); };
    await run();
    expect(logs).toContain(JSON.stringify({ app: "audit", outcome: "read-failed", status: 403 }));
  });
  it("a run in which no read answered says unread, never clean", async () => {
    events = () => { throw new GitHubNoAccess(); };
    for (const r of ["acme/kittu", "acme/other"]) activity[r] = () => { throw new GitHubError(403); };
    await run();
    expect(logs).toContain(JSON.stringify({ app: "audit", outcome: "unread", count: 0, failed: 3, skipped: 0 }));
    expect(logs.some((l) => l.includes('"clean"'))).toBe(false);
    events = () => [];
    await run();
    expect(logs).toContain(JSON.stringify({ app: "audit", outcome: "clean", count: 0, failed: 2, skipped: 0 }));
  });
  it("a failed first read leaves no baseline, so history is still not reported later", async () => {
    events = () => { throw new GitHubError(500); };
    await run();
    expect(meta.has("audit:events")).toBe(false);
    events = () => [ev("3", "evil/old")];
    await run();
    expect(dms).toEqual([]);
  });
});

describe("hostile names", () => {
  it("are sanitised in the DM and the logs", async () => {
    await run();
    events = () => [ev("1", "evil/<script>\n@everyone `x`", "Weird\nType")];
    await run();
    const all = dms[0] + logs.join("\n");
    expect(dms[0]).not.toMatch(/[<>\n@`]/);
    expect(dms[0]).toContain("evil/?script??");
    expect(all).not.toContain("script>");
  });
});

describe("what counts as the bot's push", () => {
  beforeEach(async () => {
    activity["acme/kittu"] = () => [act(5)];
    await run();
  });
  it("an entry of another login is no finding, and the mark still moves over it", async () => {
    activity["acme/kittu"] = () => [act(7, "refs/heads/x", "someone-else")];
    await run();
    expect(dms).toEqual([]);
    expect(meta.get("audit:push:acme/kittu")).toBe("7");
    activity["acme/kittu"] = () => [act(8, "refs/heads/x", "KITTU-Bot")]; // login case is no difference
    await run();
    expect(dms).toHaveLength(1);
  });
  it("only a pull request ref is no finding; a branch ref, a bare branch name, a tag, no ref and a non-string ref are", async () => {
    activity["acme/kittu"] = () => [act(6, "refs/pull/7/head")];
    await run();
    expect(dms).toEqual([]);
    expect(meta.get("audit:push:acme/kittu")).toBe("6");
    for (const [id, ref] of [[7, "refs/heads/x"], [8, undefined], [9, 5], [10, "refs/tags/v1"], [11, "main"]] as [number, unknown][]) {
      dms.length = 0;
      const entry: Record<string, unknown> = act(id, ref);
      if (ref === undefined) delete entry.ref; // `act` defaults an undefined ref to a branch: send none
      activity["acme/kittu"] = () => [entry];
      await run();
      expect(dms, String(ref)).toHaveLength(1);
    }
  });
  it("a merge by the bot is a finding whatever the type", async () => {
    activity["acme/kittu"] = () => [{ ...act(6), activity_type: "pr_merge" }];
    await run();
    expect(dms).toHaveLength(1);
  });
});

describe("the final line", () => {
  it("counts failed reads and malformed ids", async () => {
    activity["acme/kittu"] = () => [act(1)];
    await run();
    events = () => { throw new GitHubError(404); };
    activity["acme/kittu"] = () => [act(1), { id: "x1", actor: { login: BOT } }, { id: -3 }];
    await run();
    expect(last()).toEqual({ app: "audit", outcome: "clean", count: 0, failed: 1, skipped: 2 });
  });
});

describe("repository names", () => {
  it("only owner/name of [A-Za-z0-9_.-] is asked", async () => {
    state = { workspaces: [], routes: [route("a b/c"), route("a/b/c"), route("a/b?x"), route("ok-1/n_2.x")] };
    await run();
    expect(new Set(calls.map((c) => c.repo))).toEqual(new Set(["ok-1/n_2.x"]));
  });
  it("the events loop asks at most 10 repositories when none has an installation", async () => {
    state = { workspaces: [], routes: Array.from({ length: 14 }, (_, i) => route(`o/r${i}`)) };
    const a: AuditCalls = { get: async (repo, path) => { calls.push({ repo, path }); if (path.startsWith("/users/")) throw new GitHubNoAccess(); return []; } };
    await auditRun(host(), a, BOT);
    expect(calls.filter((c) => c.path.startsWith("/users/"))).toHaveLength(10);
  });
});

describe("no text from GitHub leaves", () => {
  it("a marker in free fields is in no DM and no log line", async () => {
    const M = "ZZMARKERZZ";
    await run();
    events = () => [{ id: "50", type: "PushEvent", repo: { name: "evil/r", url: M }, payload: { commits: [{ message: M, sha: M }], ref: M }, actor: { login: M, display_login: M }, org: { login: M } }];
    activity["acme/kittu"] = () => [{ id: 9, activity_type: "push", ref: `refs/heads/${M}`, before: M, after: M, timestamp: M, actor: { login: BOT, name: M, email: M } }];
    await run();
    expect(dms).toHaveLength(1);
    expect(dms.join("\n") + logs.join("\n")).not.toContain(M);
  });
});

describe("single flight", () => {
  it("a second run during the first does nothing", async () => {
    const h = host();
    let release!: () => void;
    const gate = new Promise<void>((r) => (release = r));
    const slow: AuditCalls = { get: async () => (await gate, []) };
    const p = auditRun(h, slow, BOT);
    await new Promise((r) => setTimeout(r, 0));
    await auditRun(h, api, BOT);
    expect(calls).toEqual([]);
    release();
    await p;
    await auditRun(h, api, BOT); // the guard is released
    expect(calls.length).toBeGreaterThan(0);
  });
});

describe("the same id twice in one list", () => {
  it("is one finding", async () => {
    activity["acme/kittu"] = () => [act(5)];
    await run();
    activity["acme/kittu"] = () => [act(6, "refs/pull/7/head"), act(6, "refs/heads/x")];
    await run();
    expect(dms).toHaveLength(1);
    expect(dms[0]).toContain(" 1 write(s)");
    activity["acme/kittu"] = () => [act(7), act(7)];
    await run();
    expect(dms[1]).toContain(" 1 write(s)");
    activity["acme/kittu"] = () => [act(8, "refs/heads/x", "someone-else"), act(8)];
    await run();
    expect(dms[2]).toContain(" 1 write(s)");
  });
});

describe("no installation for the events read", () => {
  it("logs one read-failed line", async () => {
    const a: AuditCalls = { get: async (_repo, path) => { if (path.startsWith("/users/")) throw new GitHubNoAccess(); return []; } };
    await auditRun(host(), a, BOT);
    expect(logs.filter((l) => l.includes('"read-failed"'))).toEqual([JSON.stringify({ app: "audit", outcome: "read-failed", status: 0 })]);
  });
});
