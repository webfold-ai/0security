---
title: Server mode and Docker
description: Run one-shot prompts from the 0 container image, or run the app on a server for a team (experimental, single node).
---

The image entry point is the `0security` CLI: arguments after the image name are `0security` arguments, and no arguments starts the web console. Images exist for `linux/amd64` and `linux/arm64`.

## One-shot prompts

```bash
docker run --rm -e OPENAI_API_KEY=$KEY -v "$PWD:/work" -w /work \
  ghcr.io/0sec-labs/0security:latest -p "Review this folder for injection bugs"
```

State lives in `/data` (`HOME=/data`); add `-v zero-data:/data` to keep findings after the container exits. The container runs as `ubuntu` (uid 1000).

Tags: `latest`, `edge` (nightly, newest green main), `v0.49.0`, `0.49` (latest 0.49.x), `<sha>`. Pin a version, digest or SHA for repeatable runs.

## Image contents

Based on `ubuntu:26.04` with Node 24, FoxGuard, common pentest and Active Directory tools, git, gh and an OpenSSH client. Docker, a JDK and Maven are not included, so `--sandbox docker` and `sbom generate --resolve` for Maven must run on the host.

Build your own with `docker build -f deploy/docker/Dockerfile -t 0:local .` (add `--build-arg INSTALL_SECLISTS=1` for about 1 GB of wordlists). The published image embeds the project's telemetry keys; your build embeds none. Set `DO_NOT_TRACK=1` to stop telemetry.

## Run the app on a server (experimental, single node)

One node, one container, one volume, no high availability (see [Not supported](#not-supported)). For AWS or Azure, see [Self-hosting](/self-hosting/).

### Start it

```bash
git clone --depth 1 https://github.com/0sec-labs/0security && cd 0security/deploy/compose
cp .env.example .env            # set ZERO_ACCESS_TOKEN (openssl rand -base64 32), uncomment one provider block
docker compose up -d
docker compose exec zero 0security -p "Reply with the single word ready"   # smoke test
```

Without a provider block no scan runs.

The console answers on `http://127.0.0.1:48123`. For remote access, point DNS at the server, open ports 80 and 443, set these in `.env` and start the Caddy proxy profile (automatic HTTPS):

```bash
ZERO_DOMAIN=0.example.com
ZERO_PUBLIC_URL=https://0.example.com
ZERO_ALLOWED_HOSTS=0.example.com
```

```bash
docker compose --profile proxy up -d
```

Without Compose, run `docker run -d --name zero -p 127.0.0.1:48123:48123 -v zero-data:/data -e ZERO_ACCESS_TOKEN=... ghcr.io/0sec-labs/0security:v0.49.0`.

Enter the access token at the address. If `ZERO_ACCESS_TOKEN` is empty, the first start prints a generated one once in `docker compose logs zero` and stores it in `/data/.0/access-token` (mode 0600). With [team accounts](#teams) (`ZERO_TEAM_CONFIG` names the file), people sign in with those instead.

### Server mode flags

`0security --host 0.0.0.0 --server-mode` is the image default; a plain `0security` binds loopback only.

| Flag | Environment | Purpose |
|---|---|---|
| `--server-mode` | `ZERO_SERVER_MODE=1` | Allow a network bind and require sign-in. |
| `--allowed-host <name>` | `ZERO_ALLOWED_HOSTS` | Host names answered; others get 403. Required with `0.0.0.0`. |
| `--trusted-proxy <cidr>` | `ZERO_TRUSTED_PROXY` | Proxies whose `X-Forwarded-*` headers are trusted. |
| `--public-url <url>` | `ZERO_PUBLIC_URL` | Public https address, for secure cookies and single sign-on. |
| `--access-token-env <name>` | `ZERO_ACCESS_TOKEN` | Access token, 32 characters or more. |
| `--shutdown-timeout <s>` | | Grace on `docker stop`. Default 20, range 1 to 600. |

The server refuses to start with no credential, a short token, or a network bind with no allowed host, and warns when the port is published without a TLS proxy (the token would travel in clear text). `GET /healthz` and `GET /readyz` (503 until the database answers) need no sign-in and expose no secrets.

### Sizing

At least 2 vCPU, 4 GB and an SSD volume, plus about 1 vCPU and 1 to 2 GB per concurrently running Thread. Run one replica: two containers on one volume corrupt the SQLite database.

### Back up

A backup contains your findings: store it securely. Copy the volume with the container stopped:

```bash
docker compose stop zero
docker run --rm -v zero_zero-data:/data -v "$PWD:/backup" ubuntu:26.04 tar czf /backup/zero-data-$(date +%F).tgz -C /data .
docker compose start zero
```

To restore, stop the container, extract the archive into the volume and start it.

### Upgrade

Back up, set `ZERO_IMAGE_TAG=v0.49.0` in `.env` (or keep `latest`), then:

```bash
docker compose pull && docker compose up -d
```

Migrations run on start. There is no in-place rollback: restore the backup and pin the older tag. The container never updates itself.

### Remote computers over SSH

`0security computers add --ssh user@host` (or Settings) connects a [remote computer](/computers/) from the container. Host key checking stays on.

```bash
ssh-keygen -t ed25519 -f zero_ed25519 -N ""                 # add the .pub to the remote authorized_keys
ssh-keyscan -t ed25519 host.example.com > known_hosts       # verify against /etc/ssh/ssh_host_ed25519_key.pub on the host
sudo chown 1000:1000 zero_ed25519 && chmod 600 zero_ed25519 # OpenSSH rejects looser permissions
docker run -d ... \
  -v "$PWD/zero_ed25519:/home/ubuntu/.ssh/id_ed25519:ro" \
  -v "$PWD/known_hosts:/home/ubuntu/.ssh/known_hosts:ro" \
  ghcr.io/0sec-labs/0security:v0.49.0
```

The remote needs Linux, Node.js, an SSH account that can run `bash`, and outbound access to your model provider. After a container restart, reconnect from Computers.

### Pull request reviews

A Sentinel with a `github-pr` trigger polls `gh pr list`. Set `GH_TOKEN` or `GITHUB_TOKEN` in `.env` to a fine-grained token limited to the reviewed repositories (read Contents, Pull requests, Metadata), or run `docker compose exec -it zero gh auth login` (kept in `/data/.config/gh`). Reviews post nothing unless you turn on comments. See [Sentinels](/sentinels/#github-pull-request-trigger).

With `ZERO_PUBLIC_URL` set, an optional GitHub webhook at `https://<your domain>/api/webhooks/github` reacts right after a push ([setup](/sentinels/#faster-with-a-github-webhook-server-mode)). It needs a valid `X-Hub-Signature-256`. The only other sign-in-free route is `/api/webhooks/trigger/<trigger-id>` for [webhook triggers](/sentinels/#webhook-trigger), which needs its own secret. Rotate a leaked secret (the old one works for 5 minutes):

```bash
docker compose exec zero 0security sentinels webhook secret rotate --yes
```

### Send the audit log to a SIEM

The audit log records privileged actions and denied attempts. The local log and `audit-verify` are free. Export and the server push need an enterprise license with `audit-export` and `siem-push` (see [Free and paid](#free-and-paid)); without one the server starts without the push and the local log keeps recording.

```bash
0security config audit-export --since 24h
0security config audit-export --format cef --type extension -o audit.cef
0security config audit-export --format syslog --follow
```

The log never stores secrets, tokens, evidence bodies or prompts. Formats are NDJSON (default), CEF and RFC 5424 syslog; deduplicate on `eventId`. Flags are in [config audit-export](/commands/#config-audit-export). To push from a server, set the destination in the server's environment (repository files and the database cannot set it); the sink is off without the URL.

```bash
ZERO_AUDIT_SINK_URL=https://siem.example.com/ingest
ZERO_AUDIT_SINK_TOKEN=...
```

- `https://` receives NDJSON, or `cef` or `syslog` via `ZERO_AUDIT_SINK_FORMAT`; the token goes in `Authorization: Bearer`.
- `syslog+tls://logs.example.com:6514` receives RFC 5424 over TLS, checked against the system trust store.
- Plain `http://` and `syslog+tcp://` work only for this machine. UDP syslog is refused.
- Restart after adding or renewing a key.

Failed batches are retried five times, then dropped. The sink starts after the newest event: load history with `config audit-export --since`. The log keeps the newest 50,000 events.

Splunk HEC is not supported.

### Check the audit log for tampering

```bash
0security config audit-verify
```

Each event hashes the one before it, so a changed, removed or reordered event breaks the chain; the command prints the first break and exits 1. It is free and offline. Someone who can rewrite the whole database can rewrite the chain, so keep the printed head hash or use a SIEM.

To anchor the head hash outside the database, get an RFC 3161 timestamp from a time-stamp authority you name (needs `audit-anchor`). Without `--tsa-ca` (or `ZERO_AUDIT_TSA_CA`) the output says the chain is untrusted.

```bash
0security config audit-anchor --tsa-url <url> -o receipt.json
0security config audit-verify --anchor receipt.json --tsa-ca tsa-ca.pem
```

Agent events from `config audit-ingest` join the same chain; see [Agent action ledger](/cra-evidence/#agent-action-ledger).

### Keep the audit log for a set time

Retention and exports with proof are enterprise features (`retention`, `audit-chain`).

```bash
0security config audit-prune --older-than 365d --archive audit-2025.ndjson          # lists what would happen
0security config audit-prune --older-than 365d --archive audit-2025.ndjson --yes    # archives, checks, then removes
```

It never overwrites an archive. Keep it: it is the only copy of those events. Export a range with its chain proof and check it anywhere, offline, with no license:

```bash
0security config audit-export --since 90d --with-proof -o audit-proof.ndjson
0security config audit-verify --file audit-proof.ndjson
```

The check cannot prove nothing was cut off the end: keep the head hash where the log's operator cannot change it.

### Not supported

- More than one replica, or a shared volume. A [preview](/high-availability/) shares the scheduler and job queue, not findings or accounts.
- Per-customer isolation: everyone who signs in shares one computer and its data.
- Webhooks other than the GitHub pull request webhook and per-trigger webhooks.
- Internet access without a TLS-terminating proxy.

### Threat model in short

The console runs security tools and uses your model keys, so access is full control. Anonymous visitors see only a sign-in page; the cookie is `HttpOnly`, `SameSite=Strict` (`Secure` over HTTPS) and wrong tokens are throttled. 0 refuses unknown hosts, other origins and changes without same-origin evidence, and trusts forwarded headers only from `--trusted-proxy`. Sign-ins, failures and refusals are audited. Keep the token secret, use HTTPS, restrict who can reach the port.

## Teams

Local use needs no account. The free server holds 5 accounts ([Team seats](#team-seats)). In the browser app, choose **Team** and create the workspace; you become owner and add editors and viewers from **Team settings**. From a terminal:

```bash
0security config set team init --config ./team.json --name "Security" --owner alex --display-name "Alex"
0security config set team add-user --config ./team.json --user morgan --display-name "Morgan" --role editor
0security --team-config ./team.json
```

Passwords come from a prompt or stdin. The file stores salted scrypt hashes: keep it `0600`. Members share one computer workspace, not separate tenants. Sessions are in memory, so a restart signs everyone out.

### OIDC sign-in

Add an `oidc` object and give each member the provider's verified `oidcSub`. Names and emails never grant membership or roles.

```json
{
  "workspace": { "id": "your-workspace-id", "name": "Security" },
  "users": [
    { "id": "alex", "name": "Alex", "role": "owner", "oidcSub": "provider-subject-id" }
  ],
  "oidc": {
    "issuer": "https://identity.example.com",
    "clientId": "your-client-id",
    "clientSecretEnv": "ZERO_TEAM_OIDC_SECRET",
    "redirectUri": "http://127.0.0.1:48123/api/team/auth/callback"
  }
}
```

Register the exact callback URL with your provider; omit `clientSecretEnv` for a public client. Sessions last eight hours.

Set `autoRedirect: true` in the `oidc` object to send a browser with no session straight to the issuer instead of showing the sign-in form. The page it asked for (path and query) is kept in the one-use `state` and returned to after the callback. Without it the page shows the password form and a single sign-on button.

### SAML sign-in

Needs an enterprise license with `saml`. Give each member the `samlNameId` the provider sends; it must match exactly, and names, emails and groups never create a member.

```json
{
  "users": [
    { "id": "alex", "name": "Alex", "role": "viewer", "samlNameId": "alex@example.com" }
  ],
  "saml": {
    "entityId": "https://0.example.com/saml",
    "acsUrl": "https://0.example.com/api/team/auth/saml/acs",
    "metadataFile": "/etc/0security/idp-metadata.xml",
    "groupAttribute": "groups",
    "groupRoles": { "sec-owners": "owner", "sec-editors": "editor", "sec-viewers": "viewer" }
  }
}
```

Give the provider the entity ID and ACS URL, or the metadata from `/api/team/auth/saml/metadata`. Set exactly one of `metadataFile` or `metadataUrl` (https). Members sign in at `/api/team/auth/saml/sso`.

With `groupAttribute` and `groupRoles`, the highest mapped group role applies and a member with no mapped group cannot sign in; otherwise the configured `role` applies. 0 accepts only correctly signed, unreplayed responses that match issuer, audience and ACS URL.

Not supported: single logout, encrypted assertions, signed requests. Tested with signed test responses, not a real Okta or Entra ID tenant. Rate limit `/api/team/auth/saml/sso` at your proxy.

### Accounts

Accounts live in the server database. On start, 0 adds team-file accounts the database lacks; it never changes an existing account, and removing a user from the file does not remove the account. Change roles in the app.

### Team seats

The free tier holds 5 accounts. A license with `rbac` sets the limit to the key's `seats` (never below 5). Seats are checked when an account is created or re-enabled (browser, `add-user`, first OIDC sign-in, SCIM); the account over the limit is refused. Disabled or deleted accounts hold no seat. `add-user` counts what the server counts: the enabled accounts in the server database (browser, OIDC and SCIM accounts included) plus team-file accounts the server has not imported yet. Nobody is locked out: after expiry (and 30 days of grace) a workspace keeps its accounts but cannot add more. No key, an unverified key or a key without `rbac` gives 5.

```bash
0security license status
```

### Create accounts at first sign-in

With `rbac`, add `jit` to the `oidc` object to create accounts at first OIDC sign-in:

```json
"oidc": { "issuer": "https://identity.example.com", "clientId": "your-client-id", "redirectUri": "http://127.0.0.1:48123/api/team/auth/callback", "jit": { "role": "viewer" } }
```

The role is `viewer` or `editor`. Everyone your provider lets through this client gets an account, so restrict the client there. These accounts count against [team seats](#team-seats). Without the license, a person not in the file is refused.

### Roles

Without a license: owner (settings, adds teammates), editor (runs threads, triages findings), viewer (reads). With `rbac`, a role is a set of permissions and two more exist: **triager** (read and triage, cannot run threads) and **auditor** (read findings and the audit log).

Permissions: `workspace.read`, `findings.read`, `findings.triage`, `threads.run`, `settings.write`, `audit.read`, `users.manage`. Every API route needs exactly one; a route with no rule is refused for everyone, including the owner.

Owners change a role on the Members page, or:

```bash
curl -X PATCH "$URL/api/team/users/morgan" -H "x-0-control-token: $TOKEN" -H "content-type: application/json" -d '{"role":"triager"}'
```

The last account that can manage users cannot be removed.

#### Custom roles and scope

Add `roles` and `businessUnits` to the team file:

```json
{
  "roles": {
    "payments-triager": { "permissions": ["findings.read", "findings.triage"], "scope": { "businessUnits": ["payments"] } }
  },
  "businessUnits": { "payments": ["acme/pay-*"] }
}
```

Set a per-account scope with the same PATCH request and `{"scope":{"repos":["acme/web"]}}`, or `{"scope":null}` to clear it. A scope limits findings views for scans whose target is a GitHub URL or `owner/name`; unfiltered routes (reports, exports, work history) are refused to a scoped account. It does not limit threads (give a scoped role no `workspace.read`) or findings API keys.

#### Roles from your identity provider

```json
"oidc": { "groupRoles": { "sec-admins": "owner", "sec-triage": "triager" }, "groupsClaim": "groups" }
```

The first matching group wins and is reapplied at each sign-in for accounts created at first sign-in or whose role came from a group; no match gives the `jit` role or viewer. Accounts in the team file, or whose role an owner changed, keep their role.

#### When the license lapses

After 30 days of grace, roles other than owner, editor and viewer count as the nearest of those, never owner.

### Provision accounts with SCIM

With `scim`, your identity provider creates, updates and disables accounts through SCIM 2.0 at `https://your-host/scim/v2`. It needs server mode and a team workspace.

Only an owner can manage SCIM tokens. In **Members**, open SCIM provisioning, name a token, select **Create token** and paste it into the provider as the bearer token. It is shown once and only its hash is kept. Or use the API:

```bash
curl -X POST "$URL/api/team/scim-tokens" -H "x-0-control-token: $TOKEN" -H "content-type: application/json" -d '{"name":"okta"}'
```

SCIM sees only accounts it created. They have no password and sign in through OIDC; the first sign-in links one only if `email_verified` is true and `email` matches exactly one unlinked account. Map SCIM groups to roles (first match wins, else `defaultRole`):

```json
"scim": { "defaultRole": "viewer", "groupRoles": { "sec-triage": "triager", "sec-admins": "owner" } }
```

When the provider deactivates or deletes an account, 0 disables it, ends its sessions and revokes the findings API keys it created. It refuses to disable the last account that can manage users. Disabling always works; creating, editing and re-enabling stop after license grace.

Supported: `Users`, `Groups`, `filter`, paging (max 200). Not supported: bulk, sort, ETags, password changes. Okta and Entra ID request shapes are handled but untested against a live tenant.

## Teams and enterprise

The core is open source under MIT OR Apache-2.0 in [`0sec-labs/0security`](https://github.com/0sec-labs/0security): the CLI, engine, browser app, GitHub Action, SBOM, evidence, OIDC and the `audit-verify` and `evidence verify` verifiers. None of it needs an account, a license key or a hosted service. Model calls go to your provider with your key. Scan inputs, findings and evidence stay on your computer, CI runner or servers; the only automatic upload is the anonymous telemetry in [Configuration](/configuration/#telemetry).

Enterprise help and dedicated deployments are arranged by contract at [0.security/enterprise](https://0.security/enterprise/); there is no shared multi-tenant cloud. A [Helm chart and EKS Terraform example](/self-hosting/#run-on-kubernetes-with-helm) covers a single replica.

### Free and paid

Free: scans, fixes, findings, SBOMs, the web console, the local audit log, self-hosting, a team server of up to 5 accounts, and verifying a compliance bundle or audit log.

Paid features live in the [`enterprise/` folder](https://github.com/0sec-labs/0security/tree/main/enterprise): a shared findings server, more than 5 accounts with finer roles, SCIM and SAML, signed evidence bundles, tamper-evident audit log with retention, audit export and SIEM push, and native Bitbucket review and fix pull requests (the Bitbucket Pipe, `0 scan` in Pipelines and Code Insights upload stay free).

Without a key, paid features refuse with a message naming the feature; the server still starts. The code is source-available under the [0security Enterprise License](https://github.com/0sec-labs/0security/blob/main/enterprise/LICENSE): production use needs a key, development and testing do not. Features in [released-free-features.json](https://github.com/0sec-labs/0security/blob/main/scripts/released-free-features.json) stay free.

Ask for a trial key at [0.security/enterprise](https://0.security/enterprise/). Keys are checked on your machine; nothing contacts a server. Set one in the environment of the process that runs 0:

```bash
export ZERO_LICENSE="<your key>"                  # or: export ZERO_LICENSE_FILE=/etc/0security/license.txt
0security license status                          # what the key unlocks, and team seats used
```

After expiry, paid features keep working for 30 days with a warning. Then paid writes stop; you can still read, export and verify your data.

### Count active developers

The yearly true-up counts people who committed to a connected repository in the last 90 days. This runs on local git history with no network call and no key:

```bash
0security license usage ~/code/api ~/code/web          # a table and a de-duplicated total
0security license usage --repos-file repos.txt --json -o usage.json
```

It counts distinct commit authors by normalized email across all branches, leaving out bots (add more with `--exclude <glob>`). `--days <n>` changes the window. Use full clones: shallow ones undercount.

JSON lists each developer as a salted SHA-256 of the email. The salt is public, so that is an id, not protection. `--show-emails` adds addresses; do not send that output outside your company.

### Collect findings from many repositories

The shared findings server collects findings from CI jobs and other machines into one console. It needs the `findings-server` feature; without it the Findings page shows only this server's findings.

```bash
0security findings keys create ci-main --scope write      # on the server
export ZERO_FINDINGS_API_KEY="<the key>"                  # in CI
0security scan . --format sarif -o scan.sarif
0security findings upload scan.sarif --to https://findings.example.com --repo acme/api --source ci-main
```

In CI, prefer `0security findings push`: it reads `ZERO_FINDINGS_URL` and `ZERO_FINDINGS_API_KEY`, labels the run from the CI environment, retries and spools undelivered results. A failed push does not fail the build unless you pass `--strict`. See [CI](/ci/#push-findings-to-the-shared-findings-server).

The server accepts SARIF 2.1.0, `scan --format json` output or a `findings rollup --export` file, up to 20 MB and 5,000 findings per upload. Re-uploads add only new findings. Suppressing needs a reason of at least 8 characters; every status change is kept in an uneditable history.

A write key only sends; a read key only reads. After license grace, new uploads stop; stored findings stay readable.

Limits: one server, one SQLite database. Every signed-in user sees every repository. A finding missing from a later upload is not marked fixed. Results from several computers are not merged.

