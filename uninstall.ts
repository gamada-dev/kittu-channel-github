// CYR-117, the GitHub channel's `uninstall` watch (docs/channel-plugins-design.md §2.3): the App is installable by anyone who finds it, and an installation on a stranger's account would give the hub
// a read token for it, so an installation on an account no `route` line names is removed. The watch lists the App's installations itself (the App JWT, one call per 100), every 15 min and at
// once when an `installation.created` webhook wakes it, so a lost webhook only delays it. Each installation is judged once (an `app_uninstall` row, never pruned): those created at or after
// `meta.uninstall_since` (written on the watch's first run; the ones before are left alone). A routed owner is `allowed`; any other is removed (`removed`, or `gone` when GitHub no longer has
// it), retried at each run for 24 h, then `gave-up` with one DM.
// `routeOwners` is the one place that decides what "named by a route" means: no State, or no route at all, is `null` and means NEVER call and write nothing (an unreadable config must not remove
// anything); the installations are judged at a later run.
import type { Env, Host, HostState } from "./channel-contract.ts";
import { appOf } from "./client.ts";

export const UNINSTALL_EVERY_MS = 15 * 60_000;
/** One day: a removal failing this long is given up. */
const GIVE_UP_MS = 24 * 3600_000;
/** A removal failing this long sends its one DM (before the give-up). */
const TELL_AFTER_MS = 10 * 60_000;
/** Removals one run tries at most. */
const PER_PASS = 5;
const SINCE = "uninstall_since";

/** The lower-cased owners of the routes' repositories, or null when there is no State or no route (never delete then). */
export function routeOwners(state: HostState | null | undefined): Set<string> | null {
  const owners = new Set((state?.routes ?? []).map((r) => String(r.repo).split("/")[0].toLowerCase()).filter(Boolean));
  return owners.size > 0 ? owners : null;
}

/** A login as shown in a log line or a DM: only [A-Za-z0-9_-], at most 39 characters. */
export const shown = (login: string): string => login.replace(/[^A-Za-z0-9_-]/g, "?").slice(0, 39);

interface Row {
  installation_id: string;
  login: string;
  fail_since: number | null;
}

/** What the watch needs of the App: its installations and the removal of one. */
export interface AppCalls {
  installations(): Promise<{ id: string; login: string; createdAt: string }[]>;
  remove(id: string): Promise<number>;
}

const log = (o: Record<string, unknown>): void => console.log(JSON.stringify(o));
const running = new WeakSet<object>();

/** The App's calls with the instance's App id and key (the same App the code host reads with, client.ts appOf), or null without them. */
export function appCalls(host: Host, env: Env): AppCalls | null {
  const a = appOf(host.sql, env);
  return a && { installations: () => a.auth.installations(), remove: (id) => a.auth.remove(id) };
}

/** One run: judge the installations made since `uninstall_since` that have no row yet, then try the removals that are due. Single flight. Counts and ids only in the log; never a token. */
export async function uninstallRun(host: Host, app: AppCalls, now = host.now()): Promise<void> {
  if (running.has(host.sql)) return;
  running.add(host.sql);
  const rows = <T>(q: string, ...p: unknown[]): T[] => host.sql.exec(q, ...p).toArray() as T[];
  try {
    const sinceRow = rows<{ value: string }>("SELECT value FROM meta WHERE key = ?", SINCE)[0];
    if (!sinceRow) {
      // the first run: what is installed now stays (the account that installed it first, the routed owners); only what comes after is judged
      host.sql.exec("INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)", SINCE, String(now));
      return;
    }
    const owners = routeOwners(await host.config());
    if (!owners) {
      log({ app: "uninstall-wait", reason: "no-routes" }); // no call, no row: judged at a later run
      return;
    }
    const since = Number(sinceRow.value);
    let listed: Awaited<ReturnType<AppCalls["installations"]>> = [];
    try {
      listed = await app.installations();
    } catch {
      log({ app: "uninstall-list-failed" });
    }
    for (const i of listed) {
      const made = Date.parse(i.createdAt);
      if (!(made >= since) || rows("SELECT 1 FROM app_uninstall WHERE installation_id = ?", i.id).length) continue;
      const allowed = owners.has(i.login.toLowerCase());
      host.sql.exec(
        "INSERT OR IGNORE INTO app_uninstall (installation_id, login, created_at, next_at, done_at, outcome) VALUES (?,?,?,?,?,?)",
        i.id, i.login, now, now, allowed ? now : null, allowed ? "allowed" : null,
      );
      if (allowed) log({ app: "uninstall", login: shown(i.login), installation: i.id, outcome: "allowed" });
    }
    // a failure sets next_at to this pass, so a row that keeps failing goes behind older due rows; on a tie, never-failed rows go first and it cannot starve them
    for (const row of rows<Row>("SELECT installation_id, login, fail_since FROM app_uninstall WHERE done_at IS NULL AND next_at <= ? ORDER BY next_at, fail_since IS NOT NULL, installation_id LIMIT ?", now, PER_PASS)) {
      const who = { login: shown(row.login), installation: row.installation_id };
      if (owners.has(row.login.toLowerCase())) {
        finish(host, row.installation_id, now, "allowed"); // a route named the owner meanwhile
        log({ app: "uninstall", ...who, outcome: "allowed" });
        continue;
      }
      let status: number;
      try {
        status = await app.remove(row.installation_id);
      } catch {
        status = 0;
      }
      if (status === 204 || status === 404) {
        const outcome = status === 204 ? "removed" : "gone";
        finish(host, row.installation_id, now, outcome);
        log({ app: "uninstall", ...who, outcome });
        continue;
      }
      await failed(host, row, now, status, who);
    }
  } finally {
    running.delete(host.sql);
  }
}

function finish(host: Host, id: string, now: number, outcome: string): void {
  host.sql.exec("UPDATE app_uninstall SET done_at = ?, outcome = ? WHERE installation_id = ?", now, outcome, id);
}

/** A removal that failed is tried again at the next run, for 24 h; one DM once it has failed TELL_AFTER_MS (or is given up). */
async function failed(host: Host, row: Row, now: number, status: number, who: { login: string; installation: string }): Promise<void> {
  const since = row.fail_since ?? now;
  const giveUp = now - since >= GIVE_UP_MS;
  if (giveUp) host.sql.exec("UPDATE app_uninstall SET fail_since = ?, done_at = ?, outcome = 'gave-up' WHERE installation_id = ?", since, now, row.installation_id);
  else host.sql.exec("UPDATE app_uninstall SET fail_since = ?, next_at = ? WHERE installation_id = ?", since, now, row.installation_id);
  log({ app: "uninstall", ...who, status, ...(giveUp ? { outcome: "gave-up" } : {}) });
  if (giveUp || now - since >= TELL_AFTER_MS) {
    // claim first: two runs at once send one DM
    if (host.sql.exec("UPDATE app_uninstall SET told = 1 WHERE installation_id = ? AND told = 0 RETURNING 1", row.installation_id).toArray().length)
      await host.dm(`Kittu could not remove the GitHub App installation ${who.installation} on ${who.login}, which no route names. The hub retries for 24 h and then stops: remove it by hand in GitHub if it is still there.`);
  }
}
