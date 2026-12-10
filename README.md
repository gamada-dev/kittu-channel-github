# kittu-channel-github

A channel plugin for Kittu: a GitHub App's webhooks in, and the code host the core reads pull requests through and comments on. GitHub is no task's origin: a webhook only wakes the core's change watch for the pull request it names (the watch's own reads are the source of truth), and the plugin answers no lines.

It offers Kittu's core:

- **the code host**: the pull request (and whether its repository is private), its reviews (trusted = owner, member or collaborator), their line comments, the head's checks (failed only for a real failure) and its conversation comments (paged by `since`; `self` = posted by this App, `performed_via_github_app.id`), read with a read-only installation token minted per repository;
- **comments on a pull request** (the core's PR conversation: one fixed reply to a comment made while Kittu was busy, and the lead's questions and answer when a round came from the pull request), posted with a separate write token (Pull requests: write, one repository, kept under 1 h). Images are removed (`![…](…)`, `![…][…]`, `<img>`), mentions are broken (`@` + a zero-width space) and the text is capped at 60,000 characters. A write mint answered 422 (the App's write permission is not accepted on the installation) or a post answered 403 is `refused`: the core sends the owner one DM per repository;
- **two watches** on the core's alarm: `uninstall` (every 15 min, and at once when an `installation.created` webhook wakes it): an installation made since the watch first ran, on an account that no route's repository names, is removed with the App JWT (retried for 24 h, one DM); and `audit` (every 60 min, only with `GITHUB_BOT_LOGIN` set): a write the agents' machine account should not make (to a routed repository, or to one that is neither routed nor its fork of one), reported in one DM.

Nothing here logs a body, a token or a JWT.

## Files

| File | What |
| --- | --- |
| `index.ts` | the plugin module (`export default`: kind `github`, verify, normalize, `codeHost`, the `uninstall` and `audit` watches), `codeHostOf` |
| `client.ts` | the App client (the JWT, the installation lookup per owner, the read and write token mints, the REST reads, the conversation comment post, the installations list and removal) |
| `uninstall.ts` | the uninstall watch |
| `audit.ts` | the audit watch |
| `channel-contract.ts` | a byte copy of Kittu's channel contract; the only thing the plugin imports from Kittu |
| `test/index.test.ts`, `test/client.test.ts`, `test/audit.test.ts` | unit tests (verify, normalize, the code host's mapping; the App client on a fake API; the audit watch on injected calls) |
| `test/hub-github.test.ts` | the host suite: the uninstall watch on Kittu's hub |

## Secrets and vars

| Name | Kind | What |
| --- | --- | --- |
| `GITHUB_WEBHOOK_SECRET_JOBS` | secret | the App's webhook secret (one for every workspace) |
| `GITHUB_APP_PRIVATE_KEY` | secret | the App's private key (PEM, PKCS#1 or PKCS#8) |
| `GITHUB_APP_ID` | var | the App's id |
| `GITHUB_BOT_LOGIN` | var, optional | the login of the machine account Kittu's agents push with (letters, digits and hyphens, at most 39); unset or malformed means the `audit` watch is off |

## The audit watch

With `GITHUB_BOT_LOGIN` set, every 60 min the watch asks GitHub what the bot account did and sends the owner one DM when it sees a write it should not make. It reads two things: the bot's public events (`GET /users/{bot}/events/public`, one page of 100), where any event on a repository that is neither a route's nor the bot's fork of one (`<bot>/<name>`) is a finding; and, for up to 10 routed repositories, the repository's activity filtered to the bot (`GET /repos/{owner}/{repo}/activity?actor={bot}&time_period=day`), where an entry by the bot outside a pull request ref is a finding (the rule is below). The DM is fixed text with the bot's login, the count and up to 5 items (`<EventType> <owner/repo>` or `push <owner/repo>`); no ref, message, title or other text from GitHub is ever included, and names are sanitised. The first run (at the first alarm after the var is set, not at the hub's start) is a baseline: it stores the newest ids (`meta` keys `audit:events`, `audit:push:<owner/repo>`) and reports nothing, and history is never reported. A mark moves before the DM is sent, so a lost DM is not repeated. A read that fails (a network error, the hub's over-budget rejection, a non-2xx answer, an unexpected body) is no finding: it leaves the marks and logs `read-failed` with the status only; a run in which no read answered logs `unread`, never `clean`. With no route the watch waits and calls nothing. Limits of GitHub's events feed: only events of the last 30 days (at most 300) are kept and an event can appear up to 6 hours late (usually 30 s), so a write is seen at the next run after it shows up there, as long as its id is above the newest id already seen (the marks assume ids grow with time; GitHub's docs state no ordering, so check it in the live probe); the activity list covers the last day. Both reads use a routed repository's read installation token (the events call uses the first routed repository that has an installation). An entry counts when its actor is the bot and its ref is not a pull request ref (`refs/pull/…`, which a pull request from the bot's fork may create; the ref is used to decide and never shown or logged), and the mark moves over every entry with a valid id. The events feed is public only: the bot's events in private repositories (its private forks, any private repository outside the routes) never appear, and for a private routed repository the events check sees only the bot's public activity. Only the first 100 events and the first 100 activity entries per run are read. The bot's fork must keep the repository's name (`<bot>/<name>`): a renamed fork gives a DM on every push to it, and two routed repositories with the same name part share one allowed fork name. Routed repositories past the tenth are not checked. A gap longer than a day between runs loses pushes (`time_period=day`). The last log line of a run is `{app:"audit", outcome, count, failed, skipped}`: `failed` is the number of reads that failed in that run (a persistent non-zero value means a check is blind) and `skipped` the number of entries dropped for a malformed id. Before setting `GITHUB_BOT_LOGIN`, run the live probe: after a fork push, a pull request from the fork and a comment by the bot, read the two lists by hand (`GET /users/{bot}/events/public` and `GET /repos/{owner}/{repo}/activity?actor={bot}`) and check they show nothing the rules above would report, and that in both lists a newer entry has a larger `id` than an older one; then set the var and see two runs end `clean` with no DM. The App needs no new permission: the activity call is covered by Contents: read, which the read token already asks for, and the public events are public data.

## GitHub App setup

1. A GitHub App with the webhook URL `https://<your Worker>/github-webhook` and a webhook secret. Repository permissions: **Pull requests: Read and write** (reads, and the conversation comments the core posts), **Issues: Read** (needed only to subscribe to the Issue comment event), Checks: Read and Contents: Read (Metadata is always read; the read token's mint asks for Contents: read). Events: Pull request, Pull request review, Pull request review comment, Check suite and **Issue comment** (installation events reach every App). Without Issues: Read and the Issue comment event, conversation comments are still found, by the core's poll (up to 5 min later, 30 min on a quiet pull request).
2. Generate a private key. Install the App on the accounts whose repositories your routes name, after their `route` lines are deployed (an installation on an account no route names is removed).
3. When the App's permissions change (for example adding Pull requests: write to an existing App), each installation's owner must accept the new permissions (GitHub e-mails them, and the installation's settings page shows a review button). Until then the write mint answers 422 and Kittu's comments are refused (one DM per repository); reads keep working.

## Add it to a Kittu instance

1. **Lock line.** In the Kittu repo, add to `hub/channels.lock` (a reviewed core change: the plugin runs in the Worker beside every secret):
   ```
   github https://github.com/<owner>/kittu-channel-github.git <40-hex commit sha>
   ```
   The line's order matters: the first installed channel that offers a capability (code host, tracker, owner DM, chat home check) is the one the core uses.
2. **Install.** `bash scripts/plugins.sh --lock hub/channels.lock --dir hub/channels --registry` installs it at that commit into `hub/channels/github/` and regenerates `hub/channels/registry.gen.ts`. `bash scripts/ci.sh` and the Worker's deploy script do this themselves; a deploy installs pinned commits only.
3. **Secrets and vars** (above) on the Worker, and the webhook URL `https://<your Worker>/github-webhook` in the GitHub app's settings.
4. **Before the commit is pushed**, Kittu's gate can take it from a local clone: `KITTU_PLUGIN_SRC=github=<path of this clone> bash scripts/ci.sh`.

## Develop

`npm ci`, then `npm test` and `npm run typecheck` run the unit tests (`test/*.test.ts`). The host suites (`test/hub-*.test.ts`) run the plugin on Kittu's in-process hub: they import `../../../src` and `../../../test`, so they run only inside a Kittu checkout, where Kittu's hub suite runs every test of this repo.

`channel-contract.ts` is a byte copy of Kittu's `hub/src/channel-contract.ts` (Kittu's `hub/test/channels.test.ts` fails when they differ). Change it in Kittu first, then copy it here.
