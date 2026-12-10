// The GitHub channel's App client (the App JWT, the installation of each repository owner, and the installation tokens, in WebCrypto). Tokens are never logged, and no error carries a body.
// Two tokens per repository, each for that one repository and kept in memory: a read token (checks, pull requests, contents: read), minted again on a 401, for every read; and a write token
// (pull requests: write) only for a conversation comment, kept while it has more than 10 min left. The installation is looked up per owner: one App serves every owner it is installed on.

/** What the code host reads of one pull request, per repository; tests inject a fake. */
export interface GitHubLike {
  getPull(n: number): Promise<{ state: string; merged: boolean; baseRef: string; headRef: string; headSha: string; headRepo: string; private: boolean | null }>;
  /** The latest check runs of a ref, paged (at most 300). */
  listCheckRuns(ref: string): Promise<{ name: string; status: string; conclusion: string | null }[]>;
  /** The line comments of one review (at most 300). `inReplyTo` = the comment it answers in a review thread (null or absent = it starts one). */
  listReviewComments(n: number, reviewId: number): Promise<{ path: string; line: number | null; body: string; inReplyTo?: number | null }[]>;
  /** The reviews of a pull request, oldest first, at most 300: the newest ones when there are more. `submittedAt` null = not submitted yet (a pending review). Throws GitHubNoAccess when the App cannot read the repository. */
  listReviews(n: number): Promise<{ id: number; state: string; body: string; login: string; association: string; submittedAt: string | null }[]>;
  /** The conversation comments of a pull request (its issue's) last updated at or after `since`, by id, at most 300. `appId` = the App that posted it (null: a person). */
  listIssueComments(n: number, since: string): Promise<{ id: number; createdAt: string; body: string; login: string; association: string; appId: number | null }[]>;
  /** One conversation comment with the write token. "refused": the write token's permission is not granted to the installation (the mint answers 422) or the post answers 403. Never throws. */
  postComment(n: number, body: string): Promise<"ok" | "refused" | "failed">;
}

/** Thrown when the App has no installation on the repository's owner: the change watch marks the row `no-access` and asks again hourly. */
export class GitHubNoAccess extends Error {
  readonly code = "no-access";
  constructor() {
    super("github no-access");
  }
}

const API = "https://api.github.com";
const TIMEOUT_MS = 15_000;
const UA = "kittu-jobs";
/** A write token is minted again when it has less than this left (GitHub's last 1 h). */
const WRITE_MARGIN_MS = 10 * 60_000;
/** Pages of 100 read at most (300 items): reviews, line comments, check runs, conversation comments. */
const PAGES = 3;

export class GitHubError extends Error {
  readonly status: number;
  constructor(status: number) {
    super(`github ${status}`);
    this.status = status;
  }
}

const b64u = (b: ArrayBuffer | Uint8Array | string): string => {
  const bytes = typeof b === "string" ? new TextEncoder().encode(b) : new Uint8Array(b);
  let s = "";
  for (const x of bytes) s += String.fromCharCode(x);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
};

const derLen = (n: number): number[] => (n < 0x80 ? [n] : n < 0x100 ? [0x81, n] : [0x82, n >> 8, n & 0xff]);
const der = (tag: number, body: Uint8Array | number[]): Uint8Array => Uint8Array.from([tag, ...derLen(body.length), ...body]);

/** A PEM private key as PKCS#8 DER. GitHub hands out PKCS#1 ("BEGIN RSA PRIVATE KEY"); WebCrypto wants PKCS#8, which is PKCS#1 in a fixed wrapper. */
export function pemToPkcs8(pem: string): Uint8Array {
  const m = /-----BEGIN ((?:RSA )?PRIVATE KEY)-----([\s\S]+?)-----END \1-----/.exec(pem);
  if (!m) throw new Error("no private key in the PEM");
  const raw = Uint8Array.from(atob(m[2].replace(/\s+/g, "")), (c) => c.charCodeAt(0));
  if (m[1] === "PRIVATE KEY") return raw;
  const algorithm = [0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00]; // rsaEncryption, NULL
  return der(0x30, [0x02, 0x01, 0x00, ...algorithm, ...der(0x04, raw)]);
}

interface AppOpts {
  appId: string;
  pem: string;
  fetch?: typeof fetch;
  now?: () => number;
}

/** The App itself: its JWT and the calls made with it. Shared by every repository's client, so the key is imported once. */
export class GitHubAppAuth {
  private key?: Promise<CryptoKey>;
  /** owner (lowercase) -> installation id; only answers that found one are kept. */
  private ids = new Map<string, string>();
  readonly f: typeof fetch;
  readonly now: () => number;
  private o: AppOpts;

  constructor(o: AppOpts) {
    this.o = o;
    this.f = o.fetch ?? ((...a) => fetch(...a));
    this.now = o.now ?? Date.now;
  }

  async jwt(): Promise<string> {
    this.key ??= crypto.subtle.importKey("pkcs8", pemToPkcs8(this.o.pem), { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["sign"]);
    const t = Math.floor(this.now() / 1000);
    const head = `${b64u(JSON.stringify({ alg: "RS256", typ: "JWT" }))}.${b64u(JSON.stringify({ iat: t - 60, exp: t + 540, iss: this.o.appId }))}`;
    return `${head}.${b64u(await crypto.subtle.sign("RSASSA-PKCS1-v1_5", await this.key, new TextEncoder().encode(head)))}`;
  }

  async call(method: string, path: string, bearer: string, body?: unknown): Promise<Response> {
    return this.f(`${API}${path}`, {
      method,
      headers: { authorization: `Bearer ${bearer}`, accept: "application/vnd.github+json", "x-github-api-version": "2022-11-28", "user-agent": UA, ...(body === undefined ? {} : { "content-type": "application/json" }) },
      body: body === undefined ? undefined : JSON.stringify(body),
      signal: AbortSignal.timeout(TIMEOUT_MS),
    });
  }

  /** The installation of `repo`'s owner (GET /repos/{owner}/{repo}/installation, App JWT), cached per owner. A 404 throws GitHubNoAccess and is not cached: the next call asks again. */
  async installation(repo: string): Promise<string> {
    const owner = repo.split("/")[0].toLowerCase();
    const hit = this.ids.get(owner);
    if (hit) return hit;
    const res = await this.call("GET", `/repos/${repo}/installation`, await this.jwt());
    if (res.status === 404) throw new GitHubNoAccess();
    if (!res.ok) throw new GitHubError(res.status);
    const j = (await res.json()) as { id?: unknown };
    if (typeof j.id !== "number" && typeof j.id !== "string") throw new GitHubError(502);
    this.ids.set(owner, String(j.id));
    return String(j.id);
  }

  /** Every installation of the App (GET /app/installations with the App JWT, 100 a page, at most `pages` pages): its id, account login and creation time. Throws on any failure. */
  async installations(pages = 10): Promise<{ id: string; login: string; createdAt: string }[]> {
    const out: { id: string; login: string; createdAt: string }[] = [];
    for (let p = 1; p <= pages; p++) {
      const res = await this.call("GET", `/app/installations?per_page=100&page=${p}`, await this.jwt());
      if (!res.ok) throw new GitHubError(res.status);
      const j = (await res.json()) as { id?: unknown; account?: { login?: unknown } | null; created_at?: unknown }[];
      if (!Array.isArray(j)) throw new GitHubError(502);
      for (const i of j) {
        const id = typeof i?.id === "number" && Number.isSafeInteger(i.id) && i.id > 0 ? String(i.id) : typeof i?.id === "string" && /^[1-9][0-9]{0,18}$/.test(i.id) ? i.id : null;
        const login = typeof i?.account?.login === "string" ? i.account.login : "";
        if (id && login && typeof i.created_at === "string") out.push({ id, login, createdAt: i.created_at });
      }
      if (j.length < 100) return out;
    }
    console.log(JSON.stringify({ app: "installations", outcome: "capped", pages })); // every page was full: installations past the cap are not seen this run
    return out;
  }

  /** DELETE /app/installations/<id> with the App JWT: the HTTP status; throws on a network error or a timeout. */
  async remove(id: string): Promise<number> {
    const res = await this.call("DELETE", `/app/installations/${id}`, await this.jwt());
    await res.body?.cancel().catch(() => {});
    return res.status;
  }

  /** The owner's installation is gone or moved (a token mint answered 404): looked up again on the next call. */
  forget(repo: string): void {
    this.ids.delete(repo.split("/")[0].toLowerCase());
  }
}

interface Opts {
  app: GitHubAppAuth;
  /** owner/name */
  repo: string;
}

/** The App of the instance's App id and key, one per database (its key import, its per-owner installation cache and the per-repository clients are reused); null without them. */
const apps = new WeakMap<object, { key: string; auth: GitHubAppAuth; repos: Map<string, GitHubApp> }>();
export function appOf(db: object, env: object): { auth: GitHubAppAuth; repo(repo: string): GitHubApp } | null {
  const e = env as Record<string, unknown>;
  const [appId, pem] = [e.GITHUB_APP_ID, e.GITHUB_APP_PRIVATE_KEY];
  if (typeof appId !== "string" || !appId || typeof pem !== "string" || !pem) return null;
  const key = `${appId}\n${pem}`;
  let a = apps.get(db);
  if (a?.key !== key) apps.set(db, (a = { key, auth: new GitHubAppAuth({ appId, pem }), repos: new Map() }));
  const app = a;
  return {
    auth: app.auth,
    repo(repo) {
      const k = repo.toLowerCase();
      if (!app.repos.has(k)) app.repos.set(k, new GitHubApp({ app: app.auth, repo }));
      return app.repos.get(k)!;
    },
  };
}

export class GitHubApp implements GitHubLike {
  private read?: string;
  private write?: { token: string; expiresAt: number };
  private o: Opts;

  constructor(o: Opts) {
    this.o = o;
  }

  /** The read token of this repository: read permissions only. */
  private async mint(): Promise<{ token: string; expiresAt: number }> {
    const res = await this.mintRes({ checks: "read", pull_requests: "read", contents: "read" });
    // 404: the owner's installation is gone or moved (looked up again next time); 422: the installation does not include this repository (an App on selected repositories). Both are no access, not a missing PR.
    if (res.status === 404 || res.status === 422) throw new GitHubNoAccess();
    return this.token(res);
  }

  /** A token of this repository with `permissions`: the mint's answer. A 404 forgets the owner's installation. */
  private async mintRes(permissions: Record<string, string>): Promise<Response> {
    const id = await this.o.app.installation(this.o.repo);
    const res = await this.o.app.call("POST", `/app/installations/${id}/access_tokens`, await this.o.app.jwt(), { repositories: [this.o.repo.split("/")[1]], permissions });
    if (res.status === 404) this.o.app.forget(this.o.repo);
    return res;
  }

  /** A 201 mint's token and its expiry; throws on any other answer. */
  private async token(res: Response): Promise<{ token: string; expiresAt: number }> {
    if (res.status !== 201) throw new GitHubError(res.status);
    const j = (await res.json()) as { token?: string; expires_at?: string };
    if (!j.token || !j.expires_at) throw new GitHubError(502);
    return { token: j.token, expiresAt: Date.parse(j.expires_at) };
  }

  /** GET with the in-memory read token; a 401 mints a new one once. */
  private async get(path: string): Promise<any> { // eslint-disable-line @typescript-eslint/no-explicit-any
    return (await this.getRes(path)).json;
  }

  /** GET of an absolute API path (`/repos/...`, `/users/...`) with this repository's read token, minted again once on a 401; the parsed JSON, or a GitHubError (its status only). */
  async getPath(path: string): Promise<unknown> {
    if (!path.startsWith("/")) throw new GitHubError(0); // never a host: the path is appended to the API's origin
    return this.get(path);
  }

  /** The same, with the answer's `Link` header (the pages of a list). */
  private async getRes(path: string): Promise<{ json: any; link: string }> { // eslint-disable-line @typescript-eslint/no-explicit-any
    for (let i = 0; i < 2; i++) {
      this.read ??= (await this.mint()).token;
      const res = await this.o.app.call("GET", path, this.read);
      // a 401, or a 404 that may come from a repository taken out of the App's selection while this token was cached: mint again once (a mint then answers 422, GitHubNoAccess); a PR
      // that is really missing answers 404 again
      if ((res.status === 401 || res.status === 404) && i === 0) {
        this.read = undefined;
        continue;
      }
      if (!res.ok) throw new GitHubError(res.status);
      return { json: await res.json(), link: res.headers.get("link") ?? "" };
    }
    throw new GitHubError(401);
  }

  /** The write token of this repository (pull requests: write, nothing else), or "refused" when the installation was not granted it (422: the App's permission is not accepted there; the read
   * mint of the same repository works, so this is not missing access). Throws on anything else (a 404: no access). */
  private async writeToken(): Promise<string | "refused"> {
    if (this.write && this.write.expiresAt - this.o.app.now() > WRITE_MARGIN_MS) return this.write.token;
    this.write = undefined;
    const res = await this.mintRes({ pull_requests: "write" });
    if (res.status === 422) {
      await res.body?.cancel().catch(() => {});
      return "refused";
    }
    this.write = await this.token(res);
    return this.write.token;
  }

  async postComment(n: number, body: string): Promise<"ok" | "refused" | "failed"> {
    try {
      for (let i = 0; i < 2; i++) {
        const token = await this.writeToken();
        if (token === "refused") return "refused";
        const res = await this.o.app.call("POST", `/repos/${this.o.repo}/issues/${n}/comments`, token, { body });
        await res.body?.cancel().catch(() => {});
        if (res.status === 201) return "ok";
        if (res.status === 401 && i === 0) {
          this.write = undefined; // revoked or expired early: minted again once
          continue;
        }
        return res.status === 403 ? "refused" : "failed";
      }
      return "failed";
    } catch {
      return "failed";
    }
  }

  /** `since` filters on the comment's last update (GitHub's rule), so a newer comment is always there; GitHub lists them by id. */
  async listIssueComments(n: number, since: string): Promise<{ id: number; createdAt: string; body: string; login: string; association: string; appId: number | null }[]> {
    const out: { id: number; createdAt: string; body: string; login: string; association: string; appId: number | null }[] = [];
    for (let page = 1; page <= PAGES; page++) {
      const j = (await this.get(`/repos/${this.o.repo}/issues/${n}/comments?since=${encodeURIComponent(since)}&per_page=100&page=${page}`)) as {
        id?: unknown; created_at?: unknown; body?: unknown; user?: { login?: unknown } | null; author_association?: unknown; performed_via_github_app?: { id?: unknown } | null;
      }[];
      if (!Array.isArray(j)) throw new GitHubError(502);
      for (const c of j)
        if (typeof c.id === "number" && typeof c.created_at === "string")
          out.push({
            id: c.id, createdAt: c.created_at, body: typeof c.body === "string" ? c.body : "", login: String(c.user?.login ?? ""), association: String(c.author_association ?? ""),
            appId: typeof c.performed_via_github_app?.id === "number" ? c.performed_via_github_app.id : null,
          });
      if (j.length < 100) break;
    }
    return out;
  }

  async getPull(n: number): Promise<{ state: string; merged: boolean; baseRef: string; headRef: string; headSha: string; headRepo: string; private: boolean | null }> {
    const p = await this.get(`/repos/${this.o.repo}/pulls/${n}`);
    return { state: p.state, merged: p.merged === true, baseRef: p.base?.ref, headRef: p.head?.ref, headSha: p.head?.sha, headRepo: p.head?.repo?.full_name, private: typeof p.base?.repo?.private === "boolean" ? p.base.repo.private : null };
  }

  async listCheckRuns(ref: string): Promise<{ name: string; status: string; conclusion: string | null }[]> {
    const out: { name: string; status: string; conclusion: string | null }[] = [];
    for (let page = 1; page <= PAGES; page++) {
      const j = await this.get(`/repos/${this.o.repo}/commits/${encodeURIComponent(ref)}/check-runs?filter=latest&per_page=100&page=${page}`);
      const runs = (j.check_runs ?? []) as { name: string; status: string; conclusion: string | null }[];
      for (const c of runs) out.push({ name: c.name, status: c.status, conclusion: c.conclusion });
      if (runs.length < 100) break;
    }
    return out;
  }

  async listReviewComments(n: number, reviewId: number): Promise<{ path: string; line: number | null; body: string; inReplyTo: number | null }[]> {
    const out: { path: string; line: number | null; body: string; inReplyTo: number | null }[] = [];
    for (let page = 1; page <= PAGES; page++) {
      const j = (await this.get(`/repos/${this.o.repo}/pulls/${n}/reviews/${reviewId}/comments?per_page=100&page=${page}`)) as { path?: unknown; line?: unknown; original_line?: unknown; body?: unknown; in_reply_to_id?: unknown }[];
      for (const c of j)
        out.push({ path: String(c.path ?? ""), line: typeof c.line === "number" ? c.line : typeof c.original_line === "number" ? c.original_line : null, body: String(c.body ?? ""), inReplyTo: typeof c.in_reply_to_id === "number" ? c.in_reply_to_id : null });
      if (j.length < 100) break;
    }
    return out;
  }

  /** GitHub lists reviews oldest first and cannot sort them: past 300, the first page's `Link` names the last page and the newest PAGES pages are read instead, so a new review is never out of reach. */
  async listReviews(n: number): Promise<{ id: number; state: string; body: string; login: string; association: string; submittedAt: string | null }[]> {
    type Raw = { id?: unknown; state?: unknown; body?: unknown; user?: { login?: unknown } | null; author_association?: unknown; submitted_at?: unknown }[];
    const page = (p: number) => this.getRes(`/repos/${this.o.repo}/pulls/${n}/reviews?per_page=100&page=${p}`);
    const first = await page(1);
    const last = Number(/<[^>]*[?&]page=(\d+)[^>]*>;\s*rel="last"/.exec(first.link)?.[1] ?? 0);
    const pages: Raw[] = [];
    if (last > PAGES) for (let p = last - PAGES + 1; p <= last; p++) pages.push((await page(p)).json as Raw);
    else {
      pages.push(first.json as Raw);
      for (let p = 2; p <= PAGES && (pages.at(-1) as Raw).length >= 100; p++) pages.push((await page(p)).json as Raw);
    }
    const out: { id: number; state: string; body: string; login: string; association: string; submittedAt: string | null }[] = [];
    for (const j of pages)
      for (const r of Array.isArray(j) ? j : [])
        if (typeof r.id === "number")
          out.push({ id: r.id, state: String(r.state ?? "").toLowerCase(), body: typeof r.body === "string" ? r.body : "", login: String(r.user?.login ?? ""), association: String(r.author_association ?? ""), submittedAt: typeof r.submitted_at === "string" ? r.submitted_at : null });
    return out;
  }
}
