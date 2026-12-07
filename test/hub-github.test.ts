// CYR-117: the hub removes a GitHub App installation made on an account no route names (the GitHub channel's `uninstall` watch, uninstall.ts). The watch lists the App's installations
// itself, every 15 min and when an `installation.created` webhook wakes it; each installation made since `uninstall_since` is judged once (an `app_uninstall` row, never pruned).
// First the judgement and the removals with injected App calls (`uninstallRun`), then the production path (real hub, `appCalls` with a real JWT on a faked api.github.com).
import { codeRef } from "../../../test/fake-github";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { render } from "../../../src/conf";
import { channel } from "../../../src/channels";
import type { Host } from "../../../src/channel-contract";
import { JobHub } from "../../../src/hub";
import { emptyState } from "../../../src/rules";
import { type FakeState, fakeState, flush, rows, seedConfig, chans } from "../../../test/fakes";
import { FakeSlack } from "../../../test/fake-slack";
import { calls, ingestBody, mockFetch, type Responder } from "../../../test/helpers";
import { type AppCalls, uninstallRun } from "../uninstall.ts";
import type { Env } from "../../../src/env";

const T0 = Date.parse("2026-12-06T10:00:00Z");
const MIN = 60_000;
const HOUR = 3_600_000;
const DAY = 24 * HOUR;

const pair = (await crypto.subtle.generateKey({ name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" }, true, ["sign", "verify"])) as CryptoKeyPair;
const pkcs8 = new Uint8Array((await crypto.subtle.exportKey("pkcs8", pair.privateKey)) as ArrayBuffer);
const PEM = `-----BEGIN PRIVATE KEY-----\n${btoa(String.fromCharCode(...pkcs8)).replace(/(.{64})/g, "$1\n")}\n-----END PRIVATE KEY-----\n`;

const route = (name: string, repo: string) => ({ name, workspace: "alpha", team: name.toUpperCase(), kind: "fake", pool: "fake", target: [] as [string, string][], repo, required: [] as string[] });
const WS = { name: "alpha", channels: chans("alpha", "T1AAAAAA"), chat: null, chats: [] };

let logs: string[];
let dms: string[];
const tableRows = (s: FakeState) => rows<Record<string, any>>(s, "SELECT * FROM app_uninstall ORDER BY installation_id"); // eslint-disable-line @typescript-eslint/no-explicit-any
const meta = (s: FakeState, key: string) => rows<{ value: string }>(s, "SELECT value FROM meta WHERE key = ?", key)[0]?.value;
const waits = () => logs.filter((l) => l === JSON.stringify({ app: "uninstall-wait", reason: "no-routes" })).length;
const iso = (ms: number) => new Date(ms).toISOString();
const newVersion = (s: FakeState, st: ReturnType<typeof emptyState>) => s.db.prepare("INSERT INTO version (id, created_at, by_email, note, rendered, sha256) VALUES (2, '2026-01-02T00:00:00Z', 'x', 'x', ?, 'x')").run(render(st));

function world(opts: { routes?: ReturnType<typeof route>[]; env?: Partial<Env> } = {}) {
  const state = fakeState();
  seedConfig(state, { workspaces: [WS], routes: opts.routes ?? [route("cyr", "Beta-Dev/kittu")] });
  const env = { ALLOWED_EMAIL: "m@example.com", GITHUB_WEBHOOK_SECRET_JOBS: "gh", GITHUB_APP_PRIVATE_KEY: PEM, GITHUB_APP_ID: "7", ...opts.env } as Env;
  const hub = new JobHub(state.storage, env, state.scheduler);
  hub.svDeps = { code: codeRef(() => ({}) as never), dm: async () => {}, limits: async () => ({ maxThreads: 1, costCap: 10, proactive: false }) };
  return { state, hub, env };
}

// ---- injected App calls ----

/** What the App says: its installations, and the status a removal answers. */
let installs: { id: string; login: string; createdAt: string }[];
let removals: string[];
let listCalls: number;
let status: () => number | "throw";
let listFails: boolean;
const app: AppCalls = {
  installations: async () => {
    listCalls++;
    if (listFails) throw new Error("github 500");
    return installs;
  },
  remove: async (id) => {
    removals.push(id);
    const st = status();
    if (st === "throw") throw new TypeError("network");
    return st;
  },
};
const inst = (id: string, login: string, at: number) => ({ id, login, createdAt: iso(at) });

/** The unit world: the GitHub channel's host, with the owner DM captured. */
function unit(opts: Parameters<typeof world>[0] = {}) {
  const w = world(opts);
  const host: Host = { ...w.hub.host("github"), dm: async (t: string) => void dms.push(t) };
  /** One run at T0 + ms. */
  const run = async (ms: number) => {
    vi.setSystemTime(T0 + ms);
    await uninstallRun(host, app, T0 + ms);
  };
  return { ...w, host, run };
}
/** The watch's first run, which only writes `uninstall_since`. */
async function started(u: ReturnType<typeof unit>) {
  await u.run(0);
  listCalls = 0;
}

beforeEach(() => {
  vi.useFakeTimers({ now: T0 });
  dms = [];
  logs = [];
  installs = [];
  removals = [];
  listCalls = 0;
  listFails = false;
  status = () => 204;
  vi.spyOn(console, "log").mockImplementation((s: unknown) => void logs.push(String(s)));
});
afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
});

describe("the first run", () => {
  it("writes uninstall_since and does nothing else: what is installed already is left alone, with no call and no row", async () => {
    installs = [inst("1", "stranger", T0 - DAY)];
    const u = unit();
    await u.run(0);
    expect(meta(u.state, "uninstall_since")).toBe(String(T0));
    expect([listCalls, removals, tableRows(u.state)]).toEqual([0, [], []]);
    await u.run(15 * MIN); // the next run judges only what came after
    expect(listCalls).toBe(1);
    expect([removals, tableRows(u.state)]).toEqual([[], []]);
    expect(meta(u.state, "uninstall_since")).toBe(String(T0));
  });
});

describe("the judgement", () => {
  it("no State (the config unreadable) or no route at all: no call, no row, one uninstall-wait line per run; a pending row stays as it is", async () => {
    const u = unit();
    await started(u);
    u.state.db.prepare("INSERT INTO app_uninstall (installation_id, login, created_at, next_at) VALUES ('555', 'stranger', ?, ?)").run(T0, T0);
    installs = [inst("1", "stranger", T0 + MIN)];
    newVersion(u.state, { ...emptyState(), workspaces: [WS], routes: [] });
    await u.run(40_000); // past the config memo: a State with no route
    expect([listCalls, removals]).toEqual([0, []]);
    expect(waits()).toBe(1);
    u.state.db.exec("DELETE FROM version WHERE id = 2");
    u.state.db.prepare("INSERT INTO version (id, created_at, by_email, note, rendered, sha256) VALUES (3, '2026-01-03T00:00:00Z', 'x', 'x', ?, 'x')").run("garbage ???");
    await u.run(5 * MIN); // the config unreadable: no State
    expect([listCalls, removals]).toEqual([0, []]);
    expect(tableRows(u.state)).toMatchObject([{ installation_id: "555", done_at: null, next_at: T0 }]); // not pushed, not tried
  });

  it("only the installations created at or after uninstall_since are judged, each once", async () => {
    const u = unit();
    await started(u);
    installs = [inst("1", "old-one", T0 - MIN), inst("2", "at-since", T0), inst("3", "later", T0 + MIN)];
    await u.run(5 * MIN);
    expect(tableRows(u.state).map((r) => r.installation_id)).toEqual(["2", "3"]);
    expect(removals.sort()).toEqual(["2", "3"]);
    await u.run(20 * MIN); // judged once: no new row, no new call
    expect(removals.length).toBe(2);
    expect(tableRows(u.state).length).toBe(2);
  });

  it("allowed (a routed owner, case differs: a row, no removal), removed (204) and gone (404)", async () => {
    const u = unit();
    await started(u);
    status = () => 204;
    installs = [inst("1", "beta-dev", T0 + MIN), inst("2", "stranger", T0 + MIN)];
    await u.run(5 * MIN);
    expect(removals).toEqual(["2"]);
    expect(tableRows(u.state)).toMatchObject([{ installation_id: "1", login: "beta-dev", outcome: "allowed", done_at: T0 + 5 * MIN }, { installation_id: "2", login: "stranger", outcome: "removed" }]);
    status = () => 404;
    installs.push(inst("3", "vanished", T0 + 6 * MIN));
    await u.run(10 * MIN);
    expect(removals).toEqual(["2", "3"]); // the 404 is not retried
    expect(tableRows(u.state).map((r) => r.outcome)).toEqual(["allowed", "removed", "gone"]);
    await u.run(30 * MIN);
    expect(removals.length).toBe(2);
    expect(logs.some((l) => l.includes('"outcome":"removed"') && l.includes('"installation":"2"'))).toBe(true);
  });

  it("a pending row whose owner became routed meanwhile: allowed, no removal", async () => {
    status = () => 503;
    const u = unit();
    await started(u);
    installs = [inst("7", "Newowner", T0 + MIN)];
    await u.run(5 * MIN);
    expect(tableRows(u.state)).toMatchObject([{ installation_id: "7", done_at: null, fail_since: T0 + 5 * MIN }]);
    newVersion(u.state, { ...emptyState(), workspaces: [WS], routes: [route("cyr", "Beta-Dev/kittu"), route("new", "newowner/app")] });
    removals = [];
    await u.run(15 * MIN + 40_000); // past the config memo
    expect(removals).toEqual([]);
    expect(tableRows(u.state)).toMatchObject([{ outcome: "allowed" }]);
  });

  it("a login with '_' is removed and the log carries the sanitised login only", async () => {
    const u = unit();
    await started(u);
    installs = [inst("9", "evil_<b>\n\"x\"_login", T0 + MIN)];
    await u.run(5 * MIN);
    expect(removals).toEqual(["9"]);
    const line = logs.find((l) => l.includes('"app":"uninstall"') && l.includes("removed"))!;
    expect(JSON.parse(line).login).toBe("evil_?b???x?_login");
    expect(line).not.toContain("<b>");
  });

  it("a failing list is logged and judges nothing; a due removal is still tried", async () => {
    status = () => 503;
    const u = unit();
    await started(u);
    installs = [inst("5", "stranger", T0 + MIN)];
    await u.run(5 * MIN); // the removal fails: pending
    removals = [];
    listFails = true;
    status = () => 204;
    await u.run(20 * MIN);
    expect(logs).toContain(JSON.stringify({ app: "uninstall-list-failed" }));
    expect(removals).toEqual(["5"]);
    expect(tableRows(u.state)).toMatchObject([{ outcome: "removed" }]);
  });

  it("at most 5 removals a run; the rest at the next run", async () => {
    const u = unit();
    await started(u);
    installs = [1, 2, 3, 4, 5, 6, 7].map((n) => inst(String(n), `s${n}`, T0 + MIN));
    await u.run(5 * MIN);
    expect(removals.length).toBe(5);
    expect(tableRows(u.state).filter((r) => r.done_at === null).length).toBe(2);
    await u.run(20 * MIN);
    expect(removals.length).toBe(7);
    expect(tableRows(u.state).filter((r) => r.outcome === "removed").length).toBe(7);
  });
});

describe("a removal that fails", () => {
  it.each([[503], [401], [403], [429], [422]])("%i is retried at the next run until it works", async (st) => {
    status = () => st;
    const u = unit();
    await started(u);
    installs = [inst("555", "stranger", T0 + MIN)];
    await u.run(5 * MIN);
    expect(removals.length).toBe(1);
    expect(tableRows(u.state)).toMatchObject([{ done_at: null, fail_since: T0 + 5 * MIN, next_at: T0 + 5 * MIN, told: 0 }]);
    await u.run(10 * MIN); // the next run, whenever it comes
    expect(removals.length).toBe(2);
    status = () => 204;
    await u.run(20 * MIN);
    expect(removals.length).toBe(3);
    expect(tableRows(u.state)).toMatchObject([{ outcome: "removed" }]);
  });

  it("a network error is retried too", async () => {
    status = () => "throw";
    const u = unit();
    await started(u);
    installs = [inst("555", "stranger", T0 + MIN)];
    await u.run(5 * MIN);
    expect(tableRows(u.state)).toMatchObject([{ done_at: null, fail_since: T0 + 5 * MIN }]);
    status = () => 204;
    await u.run(20 * MIN);
    expect(tableRows(u.state)).toMatchObject([{ outcome: "removed" }]);
  });

  it("one DM once it has failed 10 min, not before, and never a second", async () => {
    status = () => 503;
    const u = unit();
    await started(u);
    installs = [inst("555", "bad_actor", T0 + MIN)];
    await u.run(5 * MIN); // first failure
    await u.run(14 * MIN); // 9 min of failure
    expect(dms).toEqual([]);
    await u.run(15 * MIN); // 10 min
    expect(dms.length).toBe(1);
    expect(dms[0]).toContain("555");
    expect(dms[0]).toContain("bad_actor");
    expect(dms[0]).toContain("24 h");
    expect(tableRows(u.state)).toMatchObject([{ told: 1, done_at: null }]);
    await u.run(30 * MIN);
    await u.run(45 * MIN);
    expect(dms.length).toBe(1);
  });

  it("24 h of failure: gave-up, exactly one DM over the whole run, which says 24 h, and then no more calls", async () => {
    status = () => 503;
    const u = unit();
    await started(u);
    installs = [inst("555", "bad_actor", T0 + MIN)];
    for (let m = 5; m <= 24 * 60 + 20; m += 15) await u.run(m * MIN);
    expect(tableRows(u.state)).toMatchObject([{ outcome: "gave-up", told: 1 }]);
    expect(dms.length).toBe(1);
    expect(dms[0]).toContain("555");
    expect(dms[0]).toContain("bad_actor");
    expect(dms[0]).toContain("24 h");
    const n = removals.length;
    await u.run(26 * HOUR);
    await u.run(27 * HOUR);
    expect(removals.length).toBe(n); // stopped
    expect(logs.some((l) => l.includes("eyJ"))).toBe(false);
  });

  it("the give-up itself sends the DM when none went before", async () => {
    status = () => 503;
    const u = unit();
    await started(u);
    u.state.db.prepare("INSERT INTO app_uninstall (installation_id, login, created_at, next_at, fail_since) VALUES ('555', 'stranger', ?, ?, ?)").run(T0, T0, T0 - DAY);
    await u.run(0);
    expect(tableRows(u.state)).toMatchObject([{ outcome: "gave-up", told: 1 }]);
    expect(dms.length).toBe(1);
    expect(dms[0]).toContain("24 h");
  });

  it("two overlapping runs on a failing row: one removal try, one DM (a run is refused while another runs)", async () => {
    status = () => 503;
    const u = unit();
    await started(u);
    u.state.db.prepare("INSERT INTO app_uninstall (installation_id, login, created_at, next_at, fail_since) VALUES ('555', 'stranger', ?, ?, ?)").run(T0, T0, T0 - 11 * MIN); // past the DM threshold
    await Promise.all([u.run(1), u.run(1)]);
    expect(removals.length).toBe(1);
    expect(dms.length).toBe(1);
  });

  it("the DM claim is made once even when the DM itself fails", async () => {
    status = () => 503;
    const u = unit();
    await started(u);
    u.host.dm = async () => {
      throw new Error("slack down");
    };
    u.state.db.prepare("INSERT INTO app_uninstall (installation_id, login, created_at, next_at, fail_since) VALUES ('555', 'stranger', ?, ?, ?)").run(T0, T0, T0 - 11 * MIN);
    await u.run(0).catch(() => {});
    expect(tableRows(u.state)).toMatchObject([{ told: 1 }]);
  });
});

describe("the installation webhook only wakes the watch", () => {
  const norm = (event: string, action: string) => channel("github")!.normalize({ "x-github-event": event, "x-github-delivery": "d" }, "{}", { action, installation: { id: 555, account: { login: "stranger" } }, sender: { login: "someone" } });
  it("installation.created names the uninstall watch", async () => {
    expect((await norm("installation", "created")).runWatch).toBe("uninstall");
  });
  it.each([["deleted"], ["suspend"], ["unsuspend"], ["new_permissions_accepted"]])("installation.%s: no wake", async (action) => {
    expect((await norm("installation", action)).runWatch).toBeUndefined();
  });
  it("installation_repositories.added: no wake", async () => {
    expect((await norm("installation_repositories", "added")).runWatch).toBeUndefined();
  });
  it("the event carries no installation judgement: a routed account's webhook stores its event and no row", async () => {
    const w = world();
    const b = JSON.stringify({ action: "created", installation: { id: 1, account: { login: "Beta-Dev" } }, sender: { login: "someone" } });
    mockFetch();
    await ingestBody(w.hub, "github", b, { headers: { "x-github-event": "installation", "x-github-delivery": "d" } });
    await flush(w.state);
    expect(tableRows(w.state)).toEqual([]);
  });
});

// ---- the production path: the hub's own watch, appCalls with a real JWT on a faked api.github.com ----

describe("on the hub (the App's calls on a faked api.github.com)", () => {
  const slack = new FakeSlack("xoxb-j");
  let gh: { installs: { id: number | string; login: string; created: string }[]; del: () => number | "throw"; list: number };
  const github: Responder = (c) => {
    const u = new URL(c.url);
    if (u.origin !== "https://api.github.com") return undefined;
    if (c.method === "GET" && u.pathname === "/app/installations") return gh.list === 200 ? Response.json(gh.installs.map((i) => ({ id: i.id, account: { login: i.login }, created_at: i.created }))) : new Response("nope", { status: gh.list });
    if (c.method === "DELETE" && u.pathname.startsWith("/app/installations/")) {
      const st = gh.del();
      if (st === "throw") throw new TypeError("network");
      return new Response(null, { status: st });
    }
    return undefined;
  };
  const prod = () => world({ env: { SLACK_BOT_TOKEN__ALPHA: "xoxb-j", ALERT_SLACK_MEMBER__ALPHA: "UOWNER" } as Partial<Env> });
  const deleted = () => calls.filter((c) => c.method === "DELETE");
  const listed = () => calls.filter((c) => c.method === "GET" && new URL(c.url).pathname === "/app/installations");
  /** One alarm tick at T0 + ms, with what it started finished. */
  async function tick(w: ReturnType<typeof world>, ms: number) {
    vi.setSystemTime(T0 + ms);
    await w.hub.tick(T0 + ms);
    await flush(w.state);
  }
  const created = (id: number, login: string, delivery = "d1") =>
    ingestBody(w0!.hub, "github", JSON.stringify({ action: "created", installation: { id, account: { login } }, sender: { login: "someone" } }), { headers: { "x-github-event": "installation", "x-github-delivery": delivery } });
  let w0: ReturnType<typeof world> | undefined;

  beforeEach(() => {
    slack.posts = [];
    gh = { installs: [], del: () => 204, list: 200 };
    mockFetch(slack.responder, github);
    w0 = undefined;
  });

  it("an installation on an unknown account: the webhook wakes the watch, which lists and sends exactly one DELETE with the App JWT (3 parts, signed by the key); 204 = removed", async () => {
    const w = (w0 = prod());
    await tick(w, 0); // the watch's first run
    expect(meta(w.state, "uninstall_since")).toBe(String(T0));
    expect(calls.filter((c) => new URL(c.url).origin === "https://api.github.com")).toEqual([]);
    gh.installs = [{ id: 555, login: "stranger", created: iso(T0 + MIN) }];
    vi.setSystemTime(T0 + 2 * MIN);
    const r = await created(555, "stranger");
    expect(r.duplicate).toBe(false);
    await flush(w.state);
    expect(listed().length).toBe(1);
    expect(deleted().length).toBe(1);
    const d = deleted()[0];
    expect(d.url).toBe("https://api.github.com/app/installations/555");
    const jwt = (d.headers.get("authorization") ?? "").replace("Bearer ", "");
    const [h, p, sig] = jwt.split(".");
    expect(jwt.split(".").length).toBe(3);
    expect(JSON.parse(atob(p.replace(/-/g, "+").replace(/_/g, "/"))).iss).toBe("7");
    const raw = Uint8Array.from(atob(sig.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));
    expect(await crypto.subtle.verify("RSASSA-PKCS1-v1_5", pair.publicKey, raw, new TextEncoder().encode(`${h}.${p}`))).toBe(true);
    expect(tableRows(w.state)).toMatchObject([{ installation_id: "555", login: "stranger", outcome: "removed" }]);
    expect(logs.some((l) => l.includes(jwt))).toBe(false);
    expect(logs.some((l) => l.includes('"outcome":"removed"') && l.includes('"installation":"555"'))).toBe(true);
  });

  it("an installation on a routed account (case differs): a row allowed, no DELETE", async () => {
    const w = (w0 = prod());
    await tick(w, 0);
    gh.installs = [{ id: 556, login: "beta-dev", created: iso(T0 + MIN) }];
    vi.setSystemTime(T0 + 2 * MIN);
    await created(556, "beta-dev");
    await flush(w.state);
    expect(deleted()).toEqual([]);
    expect(tableRows(w.state)).toMatchObject([{ installation_id: "556", outcome: "allowed" }]);
  });

  it("a duplicate delivery wakes the watch once: one row, one call", async () => {
    const w = (w0 = prod());
    await tick(w, 0);
    gh.installs = [{ id: 555, login: "stranger", created: iso(T0 + MIN) }];
    vi.setSystemTime(T0 + 2 * MIN);
    expect((await created(555, "stranger")).duplicate).toBe(false);
    expect((await created(555, "stranger")).duplicate).toBe(true);
    await flush(w.state);
    expect(tableRows(w.state).length).toBe(1);
    expect(deleted().length).toBe(1);
    expect(listed().length).toBe(1);
  });

  it("a lost webhook only delays it: the alarm's own run, 15 min on, finds the installation", async () => {
    const w = (w0 = prod());
    await tick(w, 0);
    gh.installs = [{ id: 555, login: "stranger", created: iso(T0 + MIN) }];
    await tick(w, 5 * MIN); // not due yet
    expect(listed()).toEqual([]);
    await tick(w, 15 * MIN);
    expect(deleted().length).toBe(1);
    expect(tableRows(w.state)).toMatchObject([{ outcome: "removed" }]);
  });

  it("a removal that fails is retried at the next run (15 min), one DM to the owner after 10 min of failure, and after 24 h it is given up", async () => {
    gh.del = () => 503;
    const w = (w0 = prod());
    await tick(w, 0);
    gh.installs = [{ id: 555, login: "bad_actor", created: iso(T0 + MIN) }];
    for (let m = 15; m <= 24 * 60 + 30; m += 15) await tick(w, m * MIN);
    expect(tableRows(w.state)).toMatchObject([{ outcome: "gave-up", told: 1 }]);
    expect(slack.posts.length).toBe(1);
    expect(slack.posts[0].channel).toBe("UOWNER");
    expect(slack.posts[0].text).toContain("555");
    expect(slack.posts[0].text).toContain("24 h");
    const n = deleted().length;
    await tick(w, 26 * HOUR);
    await tick(w, 27 * HOUR);
    expect(deleted().length).toBe(n);
  });

  it("the listing refused (an App without access): logged, no row, no removal, the watch survives", async () => {
    gh.list = 401;
    const w = (w0 = prod());
    await tick(w, 0);
    await tick(w, 15 * MIN);
    expect(logs).toContain(JSON.stringify({ app: "uninstall-list-failed" }));
    expect([deleted(), tableRows(w.state)]).toEqual([[], []]);
  });

  it("rows are never pruned: a month and more on, the done and the pending row are still there", async () => {
    const w = (w0 = prod());
    await tick(w, 0);
    w.state.db.prepare("INSERT INTO app_uninstall (installation_id, login, created_at, next_at, done_at, outcome) VALUES ('1','a',?,?,?,'removed'), ('2','b',?,?,NULL,NULL)").run(T0 - 40 * DAY, T0, T0 - 40 * DAY, T0 - 40 * DAY, T0 + HOUR);
    gh.del = () => 503; // the pending one is not removed either
    await tick(w, 90 * DAY);
    expect(Number(meta(w.state, "prune_due"))).toBeGreaterThan(T0 + 90 * DAY); // the prune ran
    expect(tableRows(w.state).map((r) => r.installation_id)).toEqual(["1", "2"]);
  });
});
