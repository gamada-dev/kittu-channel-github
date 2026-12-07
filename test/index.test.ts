// The GitHub channel on its own: the signature check, normalize and the code host's mapping (./index.ts). The App client is test/client.test.ts; the host suite (hub-github.test.ts) runs the
// uninstall watch on Kittu's hub.
import { describe, expect, it } from "vitest";
import plugin, { codeHostOf } from "../index.ts";
import type { GitHubLike } from "../client.ts";
import type { ChannelEvent, Json } from "../channel-contract.ts";

// The signature below is GitHub's documented example.
const GH_SIG = "sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17";
const T0 = 1_700_000_000_000;
const bytes = (s: string) => new TextEncoder().encode(s);
const verify = (body: string, headers: Record<string, string | null>, secret: string, now: number) => {
  const h = new Headers();
  for (const [k, v] of Object.entries(headers)) if (v !== null) h.set(k, v);
  return plugin.edge.verify(h, bytes(body), now, [secret]);
};
const normalize = (j: Json, headers: Record<string, string> = {}): Promise<ChannelEvent> => Promise.resolve(plugin.normalize(headers, JSON.stringify(j), j));
const verifyGithub = (body: string, sig: string, secret: string) => verify(body, { "x-hub-signature-256": sig }, secret, T0);

describe("GitHub verify", () => {
  it("accepts the documented example and rejects variants", async () => {
    expect(await verifyGithub("Hello, World!", GH_SIG, "It's a Secret to Everybody")).toBe("ok");
    expect(await verifyGithub("Hello, World?", GH_SIG, "It's a Secret to Everybody")).toBe("bad-sig");
    expect(await verifyGithub("Hello, World!", GH_SIG.replace("sha256=", "sha1="), "It's a Secret to Everybody")).toBe("bad-sig");
  });
});

describe("normalize", () => {
  it("a review is stored and feeds no task (the core's change watch reads it): a change wake for its pull request", async () => {
    const ghBody = { action: "submitted", installation: { id: 9 }, repository: { full_name: "a/b" }, pull_request: { number: 7, head: { ref: "br", repo: { full_name: "a/b" } } }, review: { id: 5, state: "changes_requested", author_association: "OWNER" } };
    const gh = await normalize(ghBody, { "x-github-event": "pull_request_review", "x-github-delivery": "g1" });
    expect(gh).toMatchObject({ tenant: "9", name: "github.pull_request_review.submitted", type: "other", change: { repo: "a/b", number: 7 } });
    expect(gh.id).toMatch(/^[0-9a-f]{64}$/); // the SHA-256 of the signed body
    expect([gh.text, gh.ignored]).toEqual([undefined, undefined]);
  });
  it("refuses a GitHub delivery without its event or delivery header", async () => {
    const ghBody = { action: "submitted", repository: { full_name: "a/b" }, pull_request: { number: 7, head: { repo: { full_name: "a/b" } } }, review: { state: "changes_requested", author_association: "OWNER" } };
    await expect(normalize(ghBody, { "x-github-delivery": "g1" })).rejects.toThrow("bad-event");
    await expect(normalize(ghBody, { "x-github-event": "pull_request_review" })).rejects.toThrow("bad-event");
  });
  it("no GitHub review feeds work or is set aside, whoever wrote it and wherever its branch is", async () => {
    const gh = (review: object, head: object = { ref: "br", repo: { full_name: "a/b" } }) =>
      normalize({ action: "submitted", repository: { full_name: "a/b" }, pull_request: { number: 7, head }, review: { id: 5, state: "changes_requested", user: { login: "eve" }, ...review } }, { "x-github-event": "pull_request_review", "x-github-delivery": "g1" });
    const what = (e: ChannelEvent) => [e.type, e.ignored, e.text];
    for (const a of ["OWNER", "NONE"]) expect(what(await gh({ author_association: a }))).toEqual(["other", undefined, undefined]);
    expect(what(await gh({ author_association: "OWNER" }, { ref: "br", repo: { full_name: "evil/b" } }))).toEqual(["other", undefined, undefined]);
  });
});

describe("the code host (codeHostOf)", () => {
  const PULL = { state: "open", merged: false, baseRef: "main", headRef: "b", headSha: "a".repeat(40), headRepo: "o/r", private: true };
  const gh = {
    getPull: async () => PULL,
    listReviews: async () => [
      { id: 1, state: "changes_requested", body: "fix", login: "owner", association: "OWNER", submittedAt: "2026-01-01T00:00:00Z" },
      { id: 2, state: "commented", body: "hm", login: "drive-by", association: "NONE", submittedAt: null },
      { id: 3, state: "approved", body: "", login: "member", association: "MEMBER", submittedAt: "2026-01-02T00:00:00Z" },
    ],
    listReviewComments: async () => [{ body: "here", path: "a.ts", line: 3 }, { body: "re", path: "a.ts", line: null, inReplyTo: 9 }],
    listCheckRuns: async () => [
      { name: "test", status: "completed", conclusion: "failure" },
      { name: "lint", status: "completed", conclusion: "skipped" },
      { name: "build", status: "in_progress", conclusion: null },
      { name: "e2e", status: "completed", conclusion: "timed_out" },
    ],
  } as unknown as GitHubLike;
  const host = codeHostOf(() => gh);
  it("parses only this host's pull request URLs, the repository lower-cased", () => {
    expect(host.parseChange("https://github.com/Acme/Shop/pull/42")).toEqual({ repo: "acme/shop", number: 42 });
    for (const u of ["https://github.com/acme/shop/issues/42", "https://example.test/acme/shop/pull/42", "https://github.com/acme/shop/pull/42/files"]) expect(host.parseChange(u), u).toBeNull();
  });
  it("maps the pull request, the reviews (trusted = owner, member, collaborator), their comments and the checks (failed only for a real failure) to the core's shapes", async () => {
    expect(await host.getChange("o/r", 1)).toEqual({ open: true, merged: false, headSha: "a".repeat(40), private: true });
    expect((await host.listReviews("o/r", 1)).map((r) => [r.id, r.verdict, r.trusted, r.author, r.submittedAt])).toEqual([
      [1, "changes", true, "owner", "2026-01-01T00:00:00Z"], [2, "comment", false, "drive-by", null], [3, "other", true, "member", "2026-01-02T00:00:00Z"],
    ]);
    expect(await host.listReviewComments("o/r", 1, 1)).toEqual([{ body: "here", path: "a.ts", line: 3, inReplyTo: null }, { body: "re", path: "a.ts", line: null, inReplyTo: 9 }]);
    expect(await host.listChecks("o/r", "sha")).toEqual([
      { name: "test", done: true, failed: true }, { name: "lint", done: true, failed: false }, { name: "build", done: false, failed: false }, { name: "e2e", done: true, failed: true },
    ]);
  });
  it("maps conversation comments (trusted as a review's author; `self` = posted by this instance's App) and posts a comment with its mentions broken and its length capped", async () => {
    const posted: string[] = [];
    const talk = {
      ...gh,
      listIssueComments: async () => [
        { id: 1, createdAt: "2026-12-07T10:00:00Z", body: "@kittu please", login: "owner", association: "OWNER", appId: null },
        { id: 2, createdAt: "2026-12-07T10:00:01Z", body: "Kittu was busy", login: "app[bot]", association: "NONE", appId: 123 },
        { id: 3, createdAt: "2026-12-07T10:00:02Z", body: "other app", login: "ci[bot]", association: "NONE", appId: 999 },
      ],
      postComment: async (_n: number, body: string) => (posted.push(body), "ok" as const),
    } as unknown as GitHubLike;
    const h = codeHostOf(() => talk, "123");
    expect((await h.listComments("o/r", 1, "2026-12-07T09:00:00Z")).map((c) => [c.id, c.author, c.trusted, c.self])).toEqual([[1, "owner", true, false], [2, "app[bot]", false, true], [3, "ci[bot]", false, false]]);
    expect((await codeHostOf(() => talk).listComments("o/r", 1, "x")).every((c) => !c.self)).toBe(true); // no App id: nothing is its own
    expect(await h.comment("o/r", 1, "ask @alice and @org/team, mail a@b.c")).toBe("ok");
    expect(posted[0]).toBe("ask @\u200balice and @\u200borg/team, mail a@\u200bb.c");
    await h.comment("o/r", 1, "x".repeat(70_000));
    expect(posted[1]).toHaveLength(60_000);
    await h.comment("o/r", 1, "see ![shot](https://e.x/a.png) and ![ref][1] and <IMG src=\"https://e.x/b.png\" /> [a link](https://e.x) !not");
    expect(posted[2]).toBe("see  and  and  [a link](https://e.x) !not"); // images gone, links kept
    expect(await codeHostOf(() => { throw new Error("no GitHub App"); }).comment("o/r", 1, "x")).toBe("failed");
  });
  it("an issue_comment on a pull request wakes its change; one on an issue wakes nothing", async () => {
    const ev = (issue: object) => normalize({ action: "created", repository: { full_name: "A/B" }, issue, comment: { id: 5 }, installation: { id: 1 } }, { "x-github-event": "issue_comment", "x-github-delivery": "d" });
    expect((await ev({ number: 7, pull_request: { url: "x" } })).change).toEqual({ repo: "a/b", number: 7 });
    expect((await ev({ number: 7 })).change).toBeUndefined();
  });
  it("an installation.created event wakes the uninstall watch; other installation actions do not", async () => {
    const ev = (action: string) => normalize({ action, installation: { id: 1 } }, { "x-github-event": "installation", "x-github-delivery": "d" });
    expect((await ev("created")).runWatch).toBe("uninstall");
    for (const a of ["deleted", "suspend"]) expect((await ev(a)).runWatch, a).toBeUndefined();
  });
});
