# Deploying

A Linux server behind Caddy. The service keeps its queue in files, and the keys it checks come from the
launchers. Only the review page needs a secret: read access to an accounts table to sign in against.

## First install (once, on the server)

1. DNS: an `A` (and `AAAA`) record for your domain pointing at the server.
2. A user with no shell and the folders (the names `nativemons-submit.service` expects):
   ```
   sudo useradd --system --no-create-home --shell /usr/sbin/nologin nmsubmit
   sudo mkdir -p /opt/nativemons-submit/data
   sudo chown -R nmsubmit:nmsubmit /opt/nativemons-submit/data
   sudo chmod 700 /opt/nativemons-submit/data
   ```
3. The service: copy `nativemons-submit.service` to `/etc/systemd/system/`, then
   `sudo systemctl daemon-reload && sudo systemctl enable nativemons-submit`.
4. Caddy: add the block in `Caddyfile` to the server's Caddyfile with your domain, and `sudo systemctl reload
   caddy`. Caddy gets the TLS certificate on its own.

## The review page (optional, once)

`/review` lists the packages with what each adds, and approves, rejects and bans. One account signs in, named by
`NMSUBMIT_ADMIN_USER`, checked against a MySQL `users` table with bcrypt password hashes. It runs on its own
listener, so the public API never has its routes.

1. A MySQL user that can read only what signing in needs:
   ```
   CREATE USER '<db user>'@'<this server>' IDENTIFIED BY '<long random password>';
   GRANT SELECT (id, username, password, disabled, deleted_at) ON <db>.users TO '<db user>'@'<this server>';
   ```
2. `/opt/nativemons-submit/review.env` (root, 600):
   ```
   NMSUBMIT_ADMIN_LISTEN=<local address:port, the one the Caddyfile's review block points at>
   NMSUBMIT_ADMIN_USER=<the account that reviews>
   NMSUBMIT_ORIGIN=https://<your domain>
   NMSUBMIT_DB_HOST=<host:port>
   NMSUBMIT_DB_NAME=<db>
   NMSUBMIT_DB_USER=<db user>
   NMSUBMIT_DB_PASS=<that password>
   ```
   Without this file the page stays off.
3. The `@review` block in `Caddyfile`, then `sudo systemctl reload caddy`.

Five wrong passwords in 15 minutes stop signing in until they age out, and each one strikes the address like
any refused request. Sessions live in memory for 12 hours, one at a time: a restart or a new sign in ends them.

## Each deploy

`deploy.ps1` builds the Linux binary, runs the tests first, copies the binary and the service file, and
restarts the service. It reads `VPS_HOST`, `VPS_USER` and `SSH_KEY` from a `.env` beside it (see
`.env.example`; `.env` is never committed).

## Reviewing

On the server, as the service's user:
```
sudo -u nmsubmit NMSUBMIT_DATA=/opt/nativemons-submit/data /opt/nativemons-submit/nativemons-submit review list
... review show <receipt> | approve <receipt> | reject <receipt> | ban <key id> | unblock <tag|key id> | refusals [hours]
```
`review refusals` shows what was turned away in the last day: by reason, by address tag, by install, and the
addresses and installs blocked for a day. An install that keeps getting blocked is one to `ban`. Blocks are
kept in `data/blocks.json` and the address salt in `data/ipsalt`, so a restart or a deploy changes neither.
To lift a block early: `review unblock <address tag or key id>`, then `sudo systemctl restart
nativemons-submit`.
An approved package is in `data/approved/<receipt>.package`; nativeMons' `tools/zakuro-hints/merge.ps1
-Package <file>` checks it again and merges it into the hints branch.

## Check it's up

`curl https://<your domain>/v1/health` answers `ok`.
