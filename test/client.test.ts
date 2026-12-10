import { describe, expect, it } from "vitest";
import { GitHubApp, GitHubAppAuth, GitHubError, GitHubNoAccess, pemToPkcs8 } from "../client.ts";
import { codeHostOf } from "../index.ts";

const pair = (await crypto.subtle.generateKey({ name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" }, true, ["sign", "verify"])) as CryptoKeyPair;
const pkcs8 = new Uint8Array((await crypto.subtle.exportKey("pkcs8", pair.privateKey)) as ArrayBuffer);
const pem = (label: string, der: Uint8Array) => `-----BEGIN ${label}-----\n${btoa(String.fromCharCode(...der)).replace(/(.{64})/g, "$1\n")}\n-----END ${label}-----\n`;
// PKCS#8 = a fixed header + the PKCS#1 key inside an OCTET STRING (04 82 len len); the header is 26 bytes for a 2048-bit key
const pkcs1 = pkcs8.slice(26);

const b64uJson = (s: string) => JSON.parse(atob(s.replace(/-/g, "+").replace(/_/g, "/")));

interface Seen { method: string; url: string; headers: Headers; body: string }
/** The installation lookup of an owner (D6): acme's is 456 unless a test answers it. */
const INSTALL = { "GET /repos/acme/kittu/installation": () => Response.json({ id: 456 }) };
function fake(responses: Record<string, () => Response>) {
  responses = { ...INSTALL, ...responses };
  const seen: Seen[] = [];
  const f = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const req = new Request(input as RequestInfo, init);
    const s = { method: req.method, url: req.url, headers: req.headers, body: await req.text() };
    seen.push(s);
    const key = Object.keys(responses).find((k) => `${s.method} ${new URL(s.url).pathname}`.startsWith(k));
    return key ? responses[key]() : new Response("unmocked", { status: 599 });
  }) as typeof fetch;
  return { seen, f };
}
const auth = (f: typeof fetch, key = pem("PRIVATE KEY", pkcs8)) => new GitHubAppAuth({ appId: "123", pem: key, fetch: f, now: () => 1_700_000_000_000 });
const app = (f: typeof fetch, key = pem("PRIVATE KEY", pkcs8), repo = "acme/kittu") => new GitHubApp({ app: auth(f, key), repo });
/** The calls made after the installation lookup. */
const after = (seen: Seen[]) => seen.filter((s) => !s.url.endsWith("/installation"));

describe("pemToPkcs8", () => {
  it("passes PKCS#8 through and wraps PKCS#1 into the same bytes", () => {
    expect(pemToPkcs8(pem("PRIVATE KEY", pkcs8))).toEqual(pkcs8);
    expect(pemToPkcs8(pem("RSA PRIVATE KEY", pkcs1))).toEqual(pkcs8);
    expect(() => pemToPkcs8("nothing")).toThrow();
  });
});

describe("GitHubApp", () => {
  it("signs an RS256 app JWT that verifies, and mints a one-repo token with read permissions only (never a write token)", async () => {
    const { seen, f } = fake({
      "POST /app/installations/456/access_tokens": () => Response.json({ token: "ghs_x", expires_at: "2026-11-07T10:00:00Z" }, { status: 201 }),
      "GET /repos/acme/kittu/pulls/7": () => Response.json({ state: "open", merged: false, base: { ref: "main" }, head: { ref: "b", sha: "s", repo: { full_name: "acme/kittu" } } }),
    });
    await app(f, pem("RSA PRIVATE KEY", pkcs1)).getPull(7); // GitHub's own PEM form
    const s = after(seen)[0];
    expect(JSON.parse(s.body)).toEqual({ repositories: ["kittu"], permissions: { checks: "read", pull_requests: "read", contents: "read" } });
    expect(seen.find((x) => x.url.endsWith("/pulls/7"))!.headers.get("authorization")).toBe("Bearer ghs_x");
    expect(s.headers.get("user-agent")).toBe("kittu-jobs");
    const [h, p, sig] = s.headers.get("authorization")!.replace("Bearer ", "").split(".");
    expect(b64uJson(h)).toEqual({ alg: "RS256", typ: "JWT" });
    expect(b64uJson(p)).toEqual({ iat: 1_700_000_000 - 60, exp: 1_700_000_000 + 540, iss: "123" });
    const raw = Uint8Array.from(atob(sig.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));
    expect(await crypto.subtle.verify("RSASSA-PKCS1-v1_5", pair.publicKey, raw, new TextEncoder().encode(`${h}.${p}`))).toBe(true);
  });

  it("reads with a read-only token kept in memory, and mints a new one after a 401", async () => {
    let mints = 0;
    let first = true;
    const { seen, f } = fake({
      "POST /app/installations/456/access_tokens": () => Response.json({ token: `ghs_read_${++mints}`, expires_at: "2026-11-07T10:00:00Z" }, { status: 201 }),
      "GET /repos/acme/kittu/commits/main/check-runs": () => (first && !(first = false) ? new Response("{}", { status: 401 }) : Response.json({ check_runs: [{ name: "agent", status: "completed", conclusion: "success", id: 1 }] })),
      "GET /repos/acme/kittu/pulls/7": () => Response.json({ state: "open", merged: false, base: { ref: "main" }, head: { ref: "kittu/sv-1", sha: "abc", repo: { full_name: "acme/kittu" } } }),
    });
    const a = app(f);
    expect(await a.listCheckRuns("main")).toEqual([{ name: "agent", status: "completed", conclusion: "success" }]);
    expect(mints).toBe(2);
    expect(JSON.parse(after(seen)[0].body).permissions).toEqual({ checks: "read", pull_requests: "read", contents: "read" });
    expect(seen.find((s) => s.url.includes("check-runs"))!.url).toContain("filter=latest");
    expect(await a.getPull(7)).toEqual({ state: "open", merged: false, baseRef: "main", headRef: "kittu/sv-1", headSha: "abc", headRepo: "acme/kittu", private: null });
    expect(mints).toBe(2); // the second token was reused
  });

  it("lists the line comments of one review with the read token (a comment without a current line keeps its original line)", async () => {
    const { seen, f } = fake({
      "POST /app/installations/456/access_tokens": () => Response.json({ token: "ghs_read", expires_at: "2026-11-07T10:00:00Z" }, { status: 201 }),
      "GET /repos/acme/kittu/pulls/7/reviews/99/comments": () => Response.json([{ path: "a.ts", line: 3, body: "rename" }, { path: "b.ts", line: null, original_line: 8, body: "why" }, { path: "c.ts", body: "x" }]),
    });
    expect(await app(f).listReviewComments(7, 99)).toEqual([{ path: "a.ts", line: 3, body: "rename", inReplyTo: null }, { path: "b.ts", line: 8, body: "why", inReplyTo: null }, { path: "c.ts", line: null, body: "x", inReplyTo: null }]);
    expect(seen.find((s) => s.url.includes("/reviews/"))!.url).toContain("per_page=100&page=1");
  });

  it("an API error carries the status only", async () => {
    const { f } = fake({ "POST /app/installations/456/access_tokens": () => Response.json({ message: "secret detail ghs_nope" }, { status: 403 }) });
    const e = await app(f).getPull(7).then(() => null, (x) => x);
    expect(e).toBeInstanceOf(GitHubError);
    expect(e.status).toBe(403);
    expect(e.message).toBe("github 403");
  });

  it("finds the installation of each owner with the App JWT, once per owner, and mints on it (D6)", async () => {
    const { seen, f } = fake({
      "GET /repos/alpha-dev/alpha/installation": () => Response.json({ id: 789 }),
      "POST /app/installations/789/access_tokens": () => Response.json({ token: "ghs_j", expires_at: "2026-11-07T10:00:00Z" }, { status: 201 }),
      "POST /app/installations/456/access_tokens": () => Response.json({ token: "ghs_u", expires_at: "2026-11-07T10:00:00Z" }, { status: 201 }),
      "GET /repos/alpha-dev/alpha/pulls/7": () => Response.json({ state: "open", merged: false, base: { ref: "main" }, head: { ref: "b", sha: "s", repo: { full_name: "alpha-dev/alpha" } } }),
      "GET /repos/alpha-dev/other/pulls/8": () => Response.json({ state: "closed", merged: true, base: { ref: "main" }, head: { ref: "b", sha: "s", repo: { full_name: "alpha-dev/other" } } }),
      "GET /repos/acme/kittu/pulls/9": () => Response.json({ state: "open", merged: false, base: { ref: "main" }, head: { ref: "b", sha: "s", repo: { full_name: "acme/kittu" } } }),
    });
    const a = auth(f);
    expect((await new GitHubApp({ app: a, repo: "alpha-dev/alpha" }).getPull(7)).state).toBe("open");
    expect((await new GitHubApp({ app: a, repo: "alpha-dev/other" }).getPull(8)).merged).toBe(true); // the same owner: no second lookup
    await new GitHubApp({ app: a, repo: "acme/kittu" }).getPull(9);
    expect(seen.filter((s) => s.url.endsWith("/installation")).map((s) => new URL(s.url).pathname)).toEqual(["/repos/alpha-dev/alpha/installation", "/repos/acme/kittu/installation"]);
    const lookup = seen.find((s) => s.url.endsWith("/installation"))!;
    expect(lookup.headers.get("authorization")!.split(".")).toHaveLength(3); // the App JWT, not an installation token
    expect(seen.filter((s) => s.url.includes("/access_tokens")).map((s) => new URL(s.url).pathname)).toEqual(["/app/installations/789/access_tokens", "/app/installations/789/access_tokens", "/app/installations/456/access_tokens"]); // one read token per repository
  });

  it("an owner with no installation (404) is GitHubNoAccess and is asked again on the next call, so installing the App later recovers", async () => {
    let installed = false;
    const { seen, f } = fake({
      "GET /repos/alpha-dev/alpha/installation": () => (installed ? Response.json({ id: 789 }) : Response.json({ message: "Not Found" }, { status: 404 })),
      "POST /app/installations/789/access_tokens": () => Response.json({ token: "ghs_j", expires_at: "2026-11-07T10:00:00Z" }, { status: 201 }),
      "GET /repos/alpha-dev/alpha/pulls/7/reviews": () => Response.json([]),
    });
    const g = new GitHubApp({ app: auth(f), repo: "alpha-dev/alpha" });
    expect(await g.listReviews(7).then(() => null, (e) => e)).toBeInstanceOf(GitHubNoAccess);
    expect(await g.listReviews(7).then(() => null, (e) => e)).toBeInstanceOf(GitHubNoAccess);
    installed = true;
    expect(await g.listReviews(7)).toEqual([]);
    expect(seen.filter((s) => s.url.endsWith("/installation"))).toHaveLength(3);
  });

  it("lists reviews, paged, with their state lowercased and submitted_at kept null for a pending one", async () => {
    const page1 = Array.from({ length: 100 }, (_, i) => ({ id: i + 1, state: "COMMENTED", body: `b${i}`, user: { login: "m" }, author_association: "OWNER", submitted_at: "2026-11-07T10:00:00Z" }));
    const { seen, f } = fake({
      "POST /app/installations/456/access_tokens": () => Response.json({ token: "ghs_read", expires_at: "2026-11-07T10:00:00Z" }, { status: 201 }),
      "GET /repos/acme/kittu/pulls/7/reviews": () => Response.json(seen.filter((s) => s.url.includes("/reviews")).length === 1 ? page1 : [{ id: 500, state: "PENDING", body: null, user: { login: "x" }, author_association: "NONE" }]),
    });
    const r = await app(f).listReviews(7);
    expect(r).toHaveLength(101);
    expect(r[0]).toEqual({ id: 1, state: "commented", body: "b0", login: "m", association: "OWNER", submittedAt: "2026-11-07T10:00:00Z" });
    expect(r[100]).toEqual({ id: 500, state: "pending", body: "", login: "x", association: "NONE", submittedAt: null });
    expect(seen.filter((s) => s.url.includes("/reviews")).map((s) => new URL(s.url).search)).toEqual(["?per_page=100&page=1", "?per_page=100&page=2"]);
  });

  it("past 300 reviews, reads the newest three pages the first page's Link names (a new review is never out of reach)", async () => {
    const pageOf = (p: number) => Array.from({ length: p === 5 ? 20 : 100 }, (_, i) => ({ id: (p - 1) * 100 + i + 1, state: "COMMENTED", body: "", user: { login: "m" }, author_association: "OWNER", submitted_at: "2026-11-07T10:00:00Z" }));
    const { seen, f } = fake({
      "POST /app/installations/456/access_tokens": () => Response.json({ token: "ghs_read", expires_at: "2026-11-07T10:00:00Z" }, { status: 201 }),
      "GET /repos/acme/kittu/pulls/7/reviews": () => {
        const p = Number(new URL(seen.at(-1)!.url).searchParams.get("page"));
        return Response.json(pageOf(p), { headers: { link: '<https://api.github.com/repositories/1/pulls/7/reviews?per_page=100&page=2>; rel="next", <https://api.github.com/repositories/1/pulls/7/reviews?per_page=100&page=5>; rel="last"' } });
      },
    });
    const r = await app(f).listReviews(7);
    expect(seen.filter((s) => s.url.includes("/reviews")).map((s) => new URL(s.url).searchParams.get("page"))).toEqual(["1", "3", "4", "5"]);
    expect(r).toHaveLength(220);
    expect(r[0].id).toBe(201);
    expect(r.at(-1)!.id).toBe(420);
  });

  it("a mint answered 404 (the installation was removed) or 422 (the App is not given this repository) is GitHubNoAccess, not a missing pull request", async () => {
    let mint = 404;
    const { seen, f } = fake({
      "POST /app/installations/456/access_tokens": () => Response.json({ message: "x" }, { status: mint }),
      "GET /repos/acme/kittu/pulls/7": () => Response.json({ message: "Not Found" }, { status: 404 }),
    });
    const g = app(f);
    expect(await g.getPull(7).then(() => null, (e) => e)).toBeInstanceOf(GitHubNoAccess);
    mint = 422;
    expect(await g.getPull(7).then(() => null, (e) => e)).toBeInstanceOf(GitHubNoAccess);
    expect(seen.filter((s) => s.url.endsWith("/installation"))).toHaveLength(2); // the 404 forgot the owner's installation; the 422 did not
    expect(seen.some((s) => s.url.endsWith("/pulls/7"))).toBe(false);
  });

  it("through the code host (codeHostOf), a mint answered 404 or 422 is a no-access error with no 404 status, so the core's change watch never reads it as a gone pull request; a mint that works reads again", async () => {
    let mint = 404;
    const { f } = fake({
      "POST /app/installations/456/access_tokens": () => (mint === 201 ? Response.json({ token: "ghs_r", expires_at: "2099-01-01T00:00:00Z" }, { status: 201 }) : Response.json({}, { status: mint })),
      "GET /repos/acme/kittu/pulls/7": () => Response.json({ state: "open", merged: false, base: { ref: "main" }, head: { ref: "b", sha: "a".repeat(40), repo: { full_name: "acme/kittu" } } }),
    });
    const host = codeHostOf((repo) => app(f, undefined, repo));
    for (const m of [404, 422]) {
      mint = m;
      const e = await host.getChange("acme/kittu", 7).then(() => null, (x) => x);
      expect(e?.code, String(m)).toBe("no-access");
      expect(e?.status, String(m)).toBeUndefined();
    }
    mint = 201;
    expect(await host.getChange("acme/kittu", 7)).toEqual({ open: true, merged: false, headSha: "a".repeat(40), private: null });
  });

  it("a 404 under a cached read token mints again once: a repository taken out of the App's selection is GitHubNoAccess (422), a missing PR stays a 404", async () => {
    let mint = 201;
    let mints = 0;
    const { f } = fake({
      "POST /app/installations/456/access_tokens": () => (mints++, mint === 201 ? Response.json({ token: "ghs_read", expires_at: "2099-01-01T00:00:00Z" }, { status: 201 }) : Response.json({}, { status: mint })),
      "GET /repos/acme/kittu/pulls/7": () => Response.json({ state: "open", merged: false, base: { ref: "main" }, head: { ref: "b", sha: "s", repo: { full_name: "acme/kittu" } } }),
      "GET /repos/acme/kittu/pulls/9": () => Response.json({ message: "Not Found" }, { status: 404 }),
    });
    const g = app(f);
    await g.getPull(7); // the read token is cached
    expect(mints).toBe(1);
    const missing = await g.getPull(9).then(() => null, (e) => e);
    expect(missing).toBeInstanceOf(GitHubError);
    expect(missing.status).toBe(404);
    expect(mints).toBe(2); // minted again once, then the PR 404s again
    mint = 422; // the repository was taken out of the App's selection
    expect(await g.getPull(9).then(() => null, (e) => e)).toBeInstanceOf(GitHubNoAccess);
  });

  it("pages check runs past the first 100 (at most 300)", async () => {
    const runs = (n: number, from: number) => ({ check_runs: Array.from({ length: n }, (_, i) => ({ name: `c${from + i}`, status: "completed", conclusion: "success" })) });
    const { seen, f } = fake({
      "POST /app/installations/456/access_tokens": () => Response.json({ token: "ghs_read", expires_at: "2026-11-07T10:00:00Z" }, { status: 201 }),
      "GET /repos/acme/kittu/commits/abc/check-runs": () => Response.json(runs(100, 100 * (seen.filter((s) => s.url.includes("check-runs")).length - 1))),
    });
    const r = await app(f).listCheckRuns("abc");
    expect(r).toHaveLength(300);
    expect(r[299].name).toBe("c299");
    expect(seen.filter((s) => s.url.includes("check-runs"))).toHaveLength(3);
  });
});

describe("GitHubAppAuth: the installations of the App (the uninstall watch's list and removal)", () => {
  const LIST = (fn: () => Response) => ({ "GET /app/installations": fn });
  it("lists every installation with the App JWT: id, account login and creation time; malformed entries are skipped (a bad id, no account, no login, no time)", async () => {
    const { seen, f } = fake(LIST(() => Response.json([
      { id: 1, account: { login: "ok" }, created_at: "2026-12-06T10:00:00Z" },
      { id: "22", account: { login: "str-id" }, created_at: "2026-12-06T10:01:00Z" },
      { id: "abc", account: { login: "bad-id" }, created_at: "2026-12-06T10:02:00Z" },
      { id: -3, account: { login: "neg" }, created_at: "2026-12-06T10:02:00Z" },
      { id: {}, account: { login: "obj" }, created_at: "2026-12-06T10:02:00Z" },
      { id: 4, account: null, created_at: "2026-12-06T10:02:00Z" },
      { id: 5, created_at: "2026-12-06T10:02:00Z" },
      { id: 6, account: { login: 5 }, created_at: "2026-12-06T10:02:00Z" },
      { id: 7, account: { login: "" }, created_at: "2026-12-06T10:02:00Z" },
      { id: 8, account: { login: "no-time" } },
      null,
    ])));
    expect(await auth(f).installations()).toEqual([{ id: "1", login: "ok", createdAt: "2026-12-06T10:00:00Z" }, { id: "22", login: "str-id", createdAt: "2026-12-06T10:01:00Z" }]);
    expect(seen).toHaveLength(1);
    expect(new URL(seen[0].url).search).toBe("?per_page=100&page=1");
    expect(seen[0].headers.get("authorization")).toMatch(/^Bearer [^.]+\.[^.]+\.[^.]+$/);
  });

  it("reads the next page while a page is full, and throws on a refusal or a body that is no list", async () => {
    const full = Array.from({ length: 100 }, (_, i) => ({ id: i + 1, account: { login: `a${i}` }, created_at: "2026-12-06T10:00:00Z" }));
    const { seen, f } = fake(LIST(() => (seen.length === 1 ? Response.json(full) : Response.json([{ id: 500, account: { login: "z" }, created_at: "2026-12-06T10:00:00Z" }]))));
    expect(await auth(f).installations()).toHaveLength(101);
    expect(seen.map((s) => new URL(s.url).search)).toEqual(["?per_page=100&page=1", "?per_page=100&page=2"]);
    await expect(auth(fake(LIST(() => new Response("no", { status: 401 }))).f).installations()).rejects.toBeInstanceOf(GitHubError);
    await expect(auth(fake(LIST(() => Response.json({ message: "x" }))).f).installations()).rejects.toBeInstanceOf(GitHubError);
  });

  it("removes an installation with DELETE and the App JWT and answers the status; a network error throws", async () => {
    const { seen, f } = fake({ "DELETE /app/installations/555": () => new Response(null, { status: 204 }) });
    expect(await auth(f).remove("555")).toBe(204);
    expect([seen[0].method, new URL(seen[0].url).pathname]).toEqual(["DELETE", "/app/installations/555"]);
    expect(seen[0].headers.get("authorization")).toMatch(/^Bearer [^.]+\.[^.]+\.[^.]+$/);
    expect(await auth(fake({ "DELETE /app/installations/9": () => new Response(null, { status: 404 }) }).f).remove("9")).toBe(404);
    await expect(auth((async () => { throw new TypeError("network"); }) as typeof fetch).remove("1")).rejects.toThrow();
  });

  it("getPull answers whether the repository is private", async () => {
    const { f } = fake({
      "POST /app/installations/456/access_tokens": () => Response.json({ token: "ghs_x", expires_at: "2026-11-07T10:00:00Z" }, { status: 201 }),
      "GET /repos/acme/kittu/pulls/7": () => Response.json({ state: "open", merged: false, base: { ref: "main", repo: { private: true } }, head: { ref: "h", sha: "s", repo: { full_name: "acme/kittu" } } }),
    });
    const p = await app(f).getPull(7);
    expect(p.private).toBe(true);
  });
});

describe("the PR conversation: comments read with the read token, posted with a write token (pull requests: write)", () => {
  const READ = { "POST /app/installations/456/access_tokens": () => Response.json({ token: "ghs_read", expires_at: "2026-11-07T10:00:00Z" }, { status: 201 }) };
  const raw = (id: number, o: Record<string, unknown> = {}) => ({ id, created_at: `2026-12-07T10:00:${String(id % 60).padStart(2, "0")}Z`, body: `c${id}`, user: { login: "owner" }, author_association: "OWNER", ...o });

  it("lists a pull request's conversation comments since a time, paged (at most 300), with the App that posted each", async () => {
    let page = 0;
    const { seen, f } = fake({
      ...READ,
      "GET /repos/acme/kittu/issues/7/comments": () => {
        page++;
        return Response.json(page < 4 ? Array.from({ length: 100 }, (_, i) => raw(page * 1000 + i, i === 0 ? { performed_via_github_app: { id: 123 } } : {})) : []);
      },
    });
    const out = await app(f).listIssueComments(7, "2026-12-07T09:59:59Z");
    expect(out).toHaveLength(300);
    expect(page).toBe(3);
    expect(out[0]).toEqual({ id: 1000, createdAt: "2026-12-07T10:00:40Z", body: "c1000", login: "owner", association: "OWNER", appId: 123 });
    expect(out[1].appId).toBeNull();
    const u = new URL(seen.find((s) => s.url.includes("/issues/7/comments"))!.url);
    expect([u.searchParams.get("since"), u.searchParams.get("per_page"), u.searchParams.get("page")]).toEqual(["2026-12-07T09:59:59Z", "100", "1"]);
    expect(JSON.parse(after(seen)[0].body).permissions).toEqual({ checks: "read", pull_requests: "read", contents: "read" }); // reading needs no write token
  });

  it("posts with a one-repository write token (pull requests: write only), kept in memory while it has more than 10 min left", async () => {
    const { seen, f } = fake({
      "POST /app/installations/456/access_tokens": () => Response.json({ token: "ghs_write_0", expires_at: new Date(1_700_000_000_000 + 3_600_000).toISOString() }, { status: 201 }),
      "POST /repos/acme/kittu/issues/7/comments": () => new Response("{}", { status: 201 }),
    });
    const a = app(f);
    expect(await a.postComment(7, "hello")).toBe("ok");
    expect(await a.postComment(7, "again")).toBe("ok");
    const tokens = after(seen).filter((s) => s.url.endsWith("/access_tokens"));
    expect(tokens).toHaveLength(1);
    expect(JSON.parse(tokens[0].body)).toEqual({ repositories: ["kittu"], permissions: { pull_requests: "write" } });
    const posts = seen.filter((s) => s.url.endsWith("/issues/7/comments"));
    expect(posts.map((p) => JSON.parse(p.body))).toEqual([{ body: "hello" }, { body: "again" }]);
    expect(posts[0].headers.get("authorization")).toBe("Bearer ghs_write_0");
  });

  it("a write token with less than 10 min left is minted again", async () => {
    let n = 0;
    const { seen, f } = fake({
      "POST /app/installations/456/access_tokens": () => Response.json({ token: `w${++n}`, expires_at: new Date(1_700_000_000_000 + 5 * 60_000).toISOString() }, { status: 201 }),
      "POST /repos/acme/kittu/issues/7/comments": () => new Response("{}", { status: 201 }),
    });
    const a = app(f);
    await a.postComment(7, "x");
    await a.postComment(7, "y");
    expect(seen.filter((s) => s.url.endsWith("/access_tokens"))).toHaveLength(2);
  });

  it("a write mint answered 422 (the permission is not accepted on the installation) and a post answered 403 are refused; a 404 mint or another error is failed; a 401 post mints again once", async () => {
    const mint = (status: number) => ({ "POST /app/installations/456/access_tokens": () => (status === 201 ? Response.json({ token: "w", expires_at: "2026-11-07T10:00:00Z" }, { status }) : new Response("{}", { status })) });
    const post = (status: number) => ({ "POST /repos/acme/kittu/issues/7/comments": () => new Response("{}", { status }) });
    expect(await app(fake({ ...mint(422), ...post(201) }).f).postComment(7, "x")).toBe("refused");
    expect(await app(fake({ ...mint(201), ...post(403) }).f).postComment(7, "x")).toBe("refused");
    expect(await app(fake({ ...mint(404), ...post(201) }).f).postComment(7, "x")).toBe("failed");
    expect(await app(fake({ ...mint(201), ...post(500) }).f).postComment(7, "x")).toBe("failed");
    expect(await app((async () => { throw new TypeError("network"); }) as typeof fetch).postComment(7, "x")).toBe("failed");
    let first = true;
    const again = fake({ ...mint(201), "POST /repos/acme/kittu/issues/7/comments": () => new Response("{}", { status: first && !(first = false) ? 401 : 201 }) });
    expect(await app(again.f).postComment(7, "x")).toBe("ok");
    expect(again.seen.filter((s) => s.url.endsWith("/access_tokens"))).toHaveLength(2);
  });
});

describe("GitHubApp.getPath", () => {
  it("GETs an absolute path with the repository's read token, minting again once after a 401, and throws the status on a non-2xx", async () => {
    let mints = 0;
    let first = true;
    const { seen, f } = fake({
      "POST /app/installations/456/access_tokens": () => Response.json({ token: `ghs_${++mints}`, expires_at: "2026-11-07T10:00:00Z" }, { status: 201 }),
      "GET /users/bot/events/public": () => (first && !(first = false) ? new Response("{}", { status: 401 }) : Response.json([{ id: "1" }])),
      "GET /repos/acme/kittu/activity": () => new Response("{}", { status: 403 }),
    });
    const a = app(f);
    expect(await a.getPath("/users/bot/events/public?per_page=100")).toEqual([{ id: "1" }]);
    expect(mints).toBe(2);
    expect(seen.at(-1)!.headers.get("authorization")).toBe("Bearer ghs_2");
    await expect(a.getPath("/repos/acme/kittu/activity?actor=bot")).rejects.toMatchObject({ status: 403 });
  });
  it("refuses a path that is not absolute, before any call", async () => {
    const { seen, f } = fake({});
    const a = app(f);
    for (const p of ["", "repos/acme/kittu", "@evil.example/x", ".evil.example/x"]) await expect(a.getPath(p)).rejects.toBeInstanceOf(GitHubError);
    expect(seen).toHaveLength(0);
  });
});
