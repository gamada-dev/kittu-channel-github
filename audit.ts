// The GitHub channel's `audit` watch: Kittu's agents push with a separate machine account (the bot) that has read-only access to the routed repositories and pushes to its own forks. Every 60 min the watch
// asks GitHub what that account did and sends the owner one DM when it sees a write it should not make: (1) a public event of the bot on a repository that is neither a route's nor the bot's fork of
// one; (2) any activity of the bot on a routed repository, except an entry whose `ref` starts with `refs/pull/`. GitHub's docs (REST "List repository activities", read 2026-12-10) give each entry `id`
// (integer), `node_id`, `before`, `after`, `ref` (a string; the docs do not say that it is always a full ref name, or whether pull request refs are listed), `timestamp`, `activity_type` (push, force_push,
// branch_creation, branch_deletion, pr_merge, merge_queue_merge) and `actor` (null or a user with `login`). A pull request opened from the bot's fork may create `refs/pull/N/head` on the routed repository:
// that is no write by the bot, so it alone is left out (anything else, a tag or a bare name included, counts). `ref` only decides; it is never shown or logged. No `activity_type` filter: a merge by the bot
// is a finding too. Both reads use a routed repository's read installation token (client.ts GitHubApp.getPath). The first run is a baseline: history is never reported.
// Marks live in `meta` (`audit:events`, `audit:push:<owner/repo>`) and advance before the DM is sent (a lost DM is acceptable, a repeated one is not). A read that fails is no finding and moves no mark.
import type { Env, Host } from "./channel-contract.ts";
import { appOf, GitHubError, GitHubNoAccess } from "./client.ts";

export const AUDIT_EVERY_MS = 60 * 60_000;
/** Routed repositories whose activity one run reads. */
const REPOS = 10;
/** Items one DM names. */
const ITEMS = 5;
const LOGIN = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$/;
/** A repository as the Kittu core writes it (its FULL_RE). */
const FULL = /^[A-Za-z0-9._-]+\/[A-Za-z0-9._-]+$/;
const ID = /^[0-9]{1,20}$/;

/** What the watch needs of GitHub: a GET of an absolute API path with the read token of one routed repository (rejects with GitHubError on a non-2xx answer). */
export interface AuditCalls {
  get(repo: string, path: string): Promise<unknown>;
}

/** The bot's login from the env, or null when unset or malformed (the watch is then off). */
export function botOf(env: Env): string | null {
  const v = (env as Record<string, unknown>).GITHUB_BOT_LOGIN;
  return typeof v === "string" && !v.startsWith("REPLACE") && LOGIN.test(v) ? v : null; // a placeholder is unset, as index.ts `set` reads it
}

/** The calls with the instance's App (the one the code host reads with), or null without it. */
export function auditCalls(host: Host, env: Env): AuditCalls | null {
  const a = appOf(host.sql, env);
  return a && { get: (repo, path) => a.repo(repo).getPath(path) };
}

/** a > b for decimal id strings of any length (no JS number involved). */
export function idGt(a: string, b: string): boolean {
  const [x, y] = [a.replace(/^0+(?=.)/, ""), b.replace(/^0+(?=.)/, "")];
  return x.length !== y.length ? x.length > y.length : x > y;
}

/** A repository name as shown in a log line or a DM: only [A-Za-z0-9_./-], at most 100 characters. */
const shownRepo = (s: string): string => s.replace(/[^A-Za-z0-9_./-]/g, "?").slice(0, 100);
const shownType = (s: string): string => s.replace(/[^A-Za-z]/g, "?").slice(0, 40);
const idOf = (v: unknown): string | null => {
  const s = typeof v === "number" && Number.isSafeInteger(v) ? String(v) : typeof v === "string" ? v : "";
  return ID.test(s) ? s : null;
};

const log = (o: Record<string, unknown>): void => console.log(JSON.stringify(o));
const running = new WeakSet<object>();

/** One run. Single flight. Nothing from GitHub but ids, event types and repository names (sanitised) leaves this function. */
export async function auditRun(host: Host, calls: AuditCalls, bot: string): Promise<void> {
  if (running.has(host.sql)) return;
  running.add(host.sql);
  try {
    const routes = (await host.config())?.routes ?? [];
    const repos = [...new Set(routes.map((r) => String(r.repo).toLowerCase()).filter((r) => FULL.test(r)))];
    if (repos.length === 0) {
      log({ app: "audit-wait", reason: "no-routes" }); // never "everything is outside"
      return;
    }
    const mark = (k: string): string | undefined => (host.sql.exec("SELECT value FROM meta WHERE key = ?", k).toArray()[0]?.value as string | undefined);
    const setMark = (k: string, v: string): void => void host.sql.exec("INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)", k, v);
    const found: string[] = [];
    let reads = 0; // the reads that answered: a run with none says "unread", never "clean"
    let failed = 0; // the reads that failed this run
    let skipped = 0; // the entries dropped for a malformed id
    /** The array a read answered, or null (logged, counted) when it failed; `noAccess` lets GitHubNoAccess through to the caller. */
    const read = async (repo: string, path: string, noAccess = false): Promise<unknown[] | null> => {
      try {
        const j = await calls.get(repo, path);
        if (Array.isArray(j)) return (reads++, j);
        log({ app: "audit", outcome: "read-failed", status: 0 });
      } catch (e) {
        if (noAccess && e instanceof GitHubNoAccess) throw e;
        log({ app: "audit", outcome: "read-failed", status: e instanceof GitHubError ? e.status : 0 });
      }
      failed++;
      return null;
    };
    /** The ids newer than the mark are `fresh`; the mark moves to the newest id (a first run stores it and reports nothing). */
    const advance = (key: string, ids: string[]): string[] | null => {
      const old = mark(key);
      const top = ids.reduce((a, b) => (idGt(b, a) ? b : a), old ?? "0");
      if (top !== old) setMark(key, top);
      return old === undefined ? null : ids.filter((i) => idGt(i, old));
    };
    const asked = repos.slice(0, REPOS);

    // 1. public events outside the allowed repositories
    const allowed = new Set(repos.flatMap((r) => [r, `${bot.toLowerCase()}/${r.split("/")[1]}`]));
    let list: unknown[] | null = null;
    let tried = false;
    for (const repo of asked) {
      try {
        list = await read(repo, `/users/${bot}/events/public?per_page=100`, true);
        tried = true;
        break;
      } catch { /* no installation there: the next repository's token */ }
    }
    if (!tried) {
      failed++; // no asked repository has an installation
      log({ app: "audit", outcome: "read-failed", status: 0 });
    }
    if (list) {
      const items = list.flatMap((e) => {
        const o = e as { id?: unknown; type?: unknown; repo?: { name?: unknown } | null };
        const id = idOf(o?.id);
        if (!id) skipped++;
        return id ? [{ id, type: String(o.type ?? ""), name: String(o.repo?.name ?? "") }] : [];
      });
      const fresh = new Set(advance("audit:events", items.map((i) => i.id)) ?? []);
      for (const i of items) if (fresh.has(i.id) && !allowed.has(i.name.toLowerCase())) found.push(`${shownType(i.type)} ${shownRepo(i.name)}`);
    }

    // 2. a push by the bot to a routed repository: the mark moves over every valid id, only the bot's entries outside `refs/pull/` are findings
    for (const repo of asked) {
      const list = await read(repo, `/repos/${repo}/activity?actor=${bot}&time_period=day&per_page=100`);
      if (!list) continue;
      const ids: string[] = [];
      const mine = new Set<string>();
      for (const e of list) {
        const o = e as { id?: unknown; ref?: unknown; actor?: { login?: unknown } | null };
        const id = idOf(o?.id);
        if (!id) skipped++;
        else if (ids.push(id) && String(o.actor?.login ?? "").toLowerCase() === bot.toLowerCase() && !(typeof o.ref === "string" && o.ref.startsWith("refs/pull/"))) mine.add(id);
      }
      const fresh = new Set(advance(`audit:push:${repo}`, ids) ?? []);
      for (const id of mine) if (fresh.has(id)) found.push(`push ${shownRepo(repo)}`);
    }

    log({ app: "audit", outcome: found.length ? "found" : reads ? "clean" : "unread", count: found.length, failed, skipped });
    if (found.length) {
      const more = found.length > ITEMS ? ` (and ${found.length - ITEMS} more)` : "";
      await host.dm(`Kittu audit: the GitHub account ${bot} made ${found.length} write(s) outside what Kittu's agents do: ${found.slice(0, ITEMS).join(", ")}${more}. Check the account's access and the repositories named.`);
    }
  } finally {
    running.delete(host.sql);
  }
}
