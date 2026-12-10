// The GitHub channel. The GitHub App's webhooks: the signature, and the body as a stored event that wakes the change watch or the uninstall watch.
// No event feeds a task here: a task's pull request is the core's change watch's, which reads it through this channel's code host (the webhook only wakes it, D5), its conversation comments
// included (an `issue_comment` on a pull request wakes it too); the core decides what a comment is. The code host also posts the core's comments on a pull request (with a write token).
// The uninstall watch is ./uninstall.ts, the audit watch ./audit.ts. GitHub is no task's origin, so its outbound answers nothing.
import type { ChannelEvent, ChannelModule, CodeHost, Env, Host, Json } from "./channel-contract.ts";
import { appOf, type GitHubLike } from "./client.ts";
import { AUDIT_EVERY_MS, auditCalls, auditRun, botOf } from "./audit.ts";
import { appCalls, UNINSTALL_EVERY_MS, uninstallRun } from "./uninstall.ts";

const SECRET = "GITHUB_WEBHOOK_SECRET_JOBS";
/** The events whose watched pull request is read at once. */
const WAKES = ["pull_request", "pull_request_review", "pull_request_review_comment", "check_suite", "issue_comment"];
/** GitHub's limit on a comment is 65,536 characters. */
const COMMENT_MAX = 60_000;

const enc = new TextEncoder();
const hex = (b: ArrayBuffer): string => [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, "0")).join("");
const set = (env: Env, k: string): boolean => {
  const v = (env as Record<string, unknown>)[k];
  return typeof v === "string" && v !== "" && !v.startsWith("REPLACE");
};

async function hmacOk(secret: string, data: Uint8Array, hexSig: string): Promise<boolean> {
  if (!/^([0-9a-f]{2})+$/i.test(hexSig)) return false;
  const sig = Uint8Array.from(hexSig.match(/../g)!, (h) => parseInt(h, 16));
  const key = await crypto.subtle.importKey("raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["verify"]);
  return crypto.subtle.verify("HMAC", key, sig, data); // constant time
}

/** The watched change an event names: a pull request's number, or a completed check suite's head and pull requests. */
function changeOf(event: string, j: Json): ChannelEvent["change"] | undefined {
  if (!WAKES.includes(event)) return undefined;
  const repo = String(j.repository?.full_name ?? "").toLowerCase();
  if (!repo) return undefined;
  if (event === "check_suite") {
    if (j.action !== "completed") return undefined;
    const sha = typeof j.check_suite?.head_sha === "string" ? j.check_suite.head_sha : "";
    const numbers = (Array.isArray(j.check_suite?.pull_requests) ? j.check_suite.pull_requests : []).map((p: { number?: unknown }) => p?.number).filter((n: unknown): n is number => Number.isInteger(n)).slice(0, 20);
    return { repo, sha, numbers };
  }
  if (event === "issue_comment") return j.issue?.pull_request && Number.isInteger(j.issue?.number) ? { repo, number: j.issue.number } : undefined; // a pull request's conversation, not an issue's
  const number = j.pull_request?.number;
  if (!Number.isInteger(number)) return undefined;
  return { repo, number, ...(event === "pull_request" && j.action === "reopened" ? { reopened: true } : {}) };
}

/** The review author associations that may ask for changes (D2). */
export const TRUSTED = new Set(["OWNER", "MEMBER", "COLLABORATOR"]);
/** The check conclusions that are a real failure (D3); skipped, neutral, cancelled, stale and action_required never are. */
export const FAILED = new Set(["failure", "timed_out", "startup_failure"]);
const PR_URL = /^https:\/\/github\.com\/([A-Za-z0-9._-]+\/[A-Za-z0-9._-]+)\/pull\/([0-9]{1,9})$/;

/** A markdown image (`![alt](url)`, `![alt][ref]`) or an HTML `<img>`: GitHub would fetch its URL through its image proxy, so Kittu's text never carries one. */
const IMAGE = /!\[[^\]\n]*\](?:\([^)\n]*\)|\[[^\]\n]*\])|<img\b[^>]*>/gi;
/** A comment's text as Kittu posts it: no image, no mention pings anyone (`@` + a zero-width space), capped under GitHub's limit. */
export const commentText = (s: string): string => s.replace(IMAGE, "").replace(/@(?=[A-Za-z0-9])/g, "@\u200b").slice(0, COMMENT_MAX);

/** The code host over a per-repository client (`gh`; tests pass a fake): the core's neutral shapes. `appId`: this instance's App, whose comments are its own (`self`). */
export function codeHostOf(gh: (repo: string) => GitHubLike, appId?: string): CodeHost {
  const self = appId && /^[0-9]+$/.test(appId) ? Number(appId) : null;
  return {
    parseChange(url) {
      const m = PR_URL.exec(url);
      return m ? { repo: m[1].toLowerCase(), number: Number(m[2]) } : null;
    },
    async getChange(repo, n) {
      const p = await gh(repo).getPull(n);
      return { open: p.state === "open", merged: p.merged, headSha: p.headSha, private: p.private ?? null };
    },
    async listReviews(repo, n) {
      return (await gh(repo).listReviews(n)).map((v) => ({
        id: v.id, body: v.body, author: v.login, submittedAt: v.submittedAt, trusted: TRUSTED.has(v.association),
        verdict: v.state === "changes_requested" ? "changes" : v.state === "commented" ? "comment" : "other",
      }));
    },
    async listReviewComments(repo, n, review) {
      return (await gh(repo).listReviewComments(n, review)).map((c) => ({ body: c.body, path: c.path, line: c.line, inReplyTo: c.inReplyTo ?? null }));
    },
    async listChecks(repo, ref) {
      return (await gh(repo).listCheckRuns(ref)).map((c) => ({ name: c.name, done: c.status === "completed", failed: FAILED.has(c.conclusion ?? "") }));
    },
    async listComments(repo, n, since) {
      return (await gh(repo).listIssueComments(n, since)).map((c) => ({
        id: c.id, createdAt: c.createdAt, body: c.body, author: c.login, trusted: TRUSTED.has(c.association), self: self !== null && c.appId === self,
      }));
    },
    async comment(repo, n, body) {
      try {
        return await gh(repo).postComment(n, commentText(body));
      } catch {
        return "failed"; // no App configured
      }
    },
  };
}

/** The per-repository client of the instance's App (D6: the installation is looked up per owner and cached), shared with the uninstall watch (client.ts appOf). */
function client(host: Host, env: Env): (repo: string) => GitHubLike {
  return (repo) => {
    const a = appOf(host.sql, env);
    if (!a) throw new Error("no GitHub App");
    return a.repo(repo);
  };
}

const github: ChannelModule = {
  kind: "github",
  contract: 1,
  label: "GitHub",
  webhookSecret: { name: SECRET, perWorkspace: false },
  secrets: [SECRET, "GITHUB_APP_PRIVATE_KEY"],
  vars: ["GITHUB_APP_ID", "GITHUB_BOT_LOGIN"],
  ready: (env) => [SECRET, "GITHUB_APP_PRIVATE_KEY", "GITHUB_APP_ID"].every((k) => set(env, k)),
  edge: {
    signatureHeaders: ["x-hub-signature-256"],
    forward: ["x-hub-signature-256", "x-github-event", "x-github-delivery"],
    /** x-hub-signature-256 = sha256=hex HMAC-SHA256 of the raw body; GitHub sends no timestamp. */
    async verify(h, body, _now, secrets) {
      const sig = h.get("x-hub-signature-256");
      if (!sig?.startsWith("sha256=")) return "bad-sig";
      for (const s of secrets) if (await hmacOk(s, body, sig.slice(7))) return "ok";
      return "bad-sig";
    },
  },
  async normalize(h, body, j) {
    const delivery = h["x-github-delivery"];
    const event = h["x-github-event"];
    if (!delivery || !event) throw new Error("bad-event");
    const change = changeOf(event, j);
    return {
      // GitHub signs only the body and sends no timestamp, so the key is the hash of the signed bytes (the delivery and event headers are unsigned); a byte-identical genuine body carries nothing new
      id: hex(await crypto.subtle.digest("SHA-256", enc.encode(body))),
      deliveryId: delivery,
      name: `github.${event}${j.action ? "." + j.action : ""}`,
      tenant: typeof j.installation?.id === "number" || typeof j.installation?.id === "string" ? String(j.installation.id) : "",
      type: "other",
      actor: null,
      ...(change ? { change } : {}),
      // an installation on an account no route names is removed
      ...(event === "installation" && j.action === "created" ? { runWatch: "uninstall" } : {}),
    };
  },
  outbound: () => ({ notify: async () => false }),
  codeHost: (host, env) => codeHostOf(client(host, env), String((env as Record<string, unknown>).GITHUB_APP_ID ?? "")),
  watches: [
    {
      name: "uninstall", everyMs: UNINSTALL_EVERY_MS, ready: (_host, env) => set(env, "GITHUB_APP_ID") && set(env, "GITHUB_APP_PRIVATE_KEY"),
      run: async (host, env, now) => {
        const app = appCalls(host, env);
        if (app) await uninstallRun(host, app, now);
      },
    },
    {
      // the writes the bot account should not make (audit.ts); off while GITHUB_BOT_LOGIN is unset
      name: "audit", everyMs: AUDIT_EVERY_MS, ready: (_host, env) => set(env, "GITHUB_APP_ID") && set(env, "GITHUB_APP_PRIVATE_KEY") && botOf(env) !== null,
      run: async (host, env) => {
        const calls = auditCalls(host, env);
        const bot = botOf(env);
        if (calls && bot) await auditRun(host, calls, bot);
      },
    },
  ],
};

export default github;
