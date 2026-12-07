# kittu-channel-github

A channel plugin for Kittu: a GitHub App's webhooks in, and the code host the core reads pull requests through and comments on. GitHub is no task's origin: a webhook only wakes the core's change watch for the pull request it names (the watch's own reads are the source of truth), and the plugin answers no lines.

It offers Kittu's core:

- **the code host**: the pull request (and whether its repository is private), its reviews (trusted = owner, member or collaborator), their line comments, the head's checks (failed only for a real failure) and its conversation comments (paged by `since`; `self` = posted by this App, `performed_via_github_app.id`), read with a read-only installation token minted per repository;
- **comments on a pull request** (the core's PR conversation: one fixed reply to a comment made while Kittu was busy, and the lead's questions and answer when a round came from the pull request), posted with a separate write token (Pull requests: write, one repository, kept under 1 h). Images are removed (`![…](…)`, `![…][…]`, `<img>`), mentions are broken (`@` + a zero-width space) and the text is capped at 60,000 characters. A write mint answered 422 (the App's write permission is not accepted on the installation) or a post answered 403 is `refused`: the core sends the owner one DM per repository;
- **a watch** on the core's alarm: `uninstall` (every 15 min, and at once when an `installation.created` webhook wakes it): an installation made since the watch first ran, on an account that no route's repository names, is removed with the App JWT (retried for 24 h, one DM).

Nothing here logs a body, a token or a JWT.

## Files

| File | What |
| --- | --- |
| `index.ts` | the plugin module (`export default`: kind `github`, verify, normalize, `codeHost`, the `uninstall` watch), `codeHostOf` |
| `client.ts` | the App client (the JWT, the installation lookup per owner, the read and write token mints, the REST reads, the conversation comment post, the installations list and removal) |
| `uninstall.ts` | the uninstall watch |
| `channel-contract.ts` | a byte copy of Kittu's channel contract; the only thing the plugin imports from Kittu |
| `test/index.test.ts`, `test/client.test.ts` | unit tests (verify, normalize, the code host's mapping; the App client on a fake API) |
| `test/hub-github.test.ts` | the host suite: the uninstall watch on Kittu's hub |

## Secrets and vars

| Name | Kind | What |
| --- | --- | --- |
| `GITHUB_WEBHOOK_SECRET_JOBS` | secret | the App's webhook secret (one for every workspace) |
| `GITHUB_APP_PRIVATE_KEY` | secret | the App's private key (PEM, PKCS#1 or PKCS#8) |
| `GITHUB_APP_ID` | var | the App's id |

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
