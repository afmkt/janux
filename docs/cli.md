# CLI reference

One binary, two kinds of behavior:

- **No subcommand** → `janux` boots the auth server (OIDC provider, hosted UI,
  admin API) and serves until stopped.
- **A subcommand** (`dump-frontend`, `rotate-key`) → a **cold operation**: it acts
  on the config/database or the embedded frontend, prints a result, and exits.
  The server never starts.

```text
janux [OPTIONS] [COMMAND]

Commands:
  dump-frontend   Dump the embedded frontend into DIR as an override scaffold, then exit
  rotate-key      Re-encrypt every at-rest secret under a new encryption key, then exit
  help            Print this message or the help of the given subcommand(s)

Options:
  -c, --config <CONFIG>  Path to the TOML config file (default: ./janux.toml)
  -h, --help             Print help
  -V, --version          Print version
```

## Running the server (no subcommand)

```console
janux                                # loads ./janux.toml from the working dir
janux --config /etc/janux/janux.toml
```

The config file is **required** and is the only locator janux has — there is
no layering, no fallback path, and no auto-loaded `.env`. A missing or
malformed file is a clean `FATAL` exit with guidance, never a half-boot.
Individual values can be overridden with `JANUX__*` env vars (highest
precedence), e.g. `JANUX__database_url`, `JANUX__encryption_key`.

Boot also demands, before anything else:

- a non-empty `database_url` (`turso:./data/janux.db` or a PostgreSQL URL) —
  janux has no fallback database location;
- an `encryption_key` (64 hex chars, `openssl rand -hex 32`) — absent is
  fatal, and the well-known example key is a boot FATAL in production mode
  (`debug = false`, the default) — a loud WARN with `debug = true`; the cold
  `rotate-key` command proceeds under the FATAL condition because it is the
  remedy.

While serving, logs go to stdout. Full config semantics:
[`config.md`](config.md).

## Cold subcommands

Both subcommands exit without starting the server. Logs go to **stderr**, the
result goes to **stdout**, so the output stays machine-readable (pipe, parse,
script it). Exit code `0` on success, `1` on any failure (bad config, empty
`database_url`, missing `encryption_key`, DB errors).

Stopping the running server is only required for `rotate-key`: janux holds the
database's exclusive lock while running, and `rotate-key` opens that database.
`dump-frontend` touches neither config nor database — it unpacks files
embedded in the binary — so it runs safely against a live instance. (One
caveat: it overwrites files in DIR, so dumping into a live `pages_dir`
changes the hosted UI immediately — serving reads the tree per request. Dump
to a scratch directory and copy files over selectively.)

### `janux dump-frontend <DIR>`

Extracts the frontend embedded in the binary — hosted pages **and** the email
template (`email-template.html`) — into `DIR` as a scaffold for overrides,
then exits. `DIR` is created if missing; existing files are overwritten. A
`.janux-version` marker file records the janux version that produced the dump.

`DIR` is the tenant-level `pages_dir` root: root-level files are inherited by
every domain, `{DIR}/{domain-id}/` subdirectories customize one domain. Prune
the dump to the files you actually want to override — serving is per-file
with fallback to the embedded copy, so an empty scaffold is harmless.

This command needs **no config file and no database** (it runs before any
config is loaded and never opens the database) — the binary alone is enough,
and it is safe to run while the server is up. The full rebranding workflow
(theming tokens, per-domain overrides, email templates, no-rebuild serving):
[`frontend-customization.md`](frontend-customization.md).

```console
janux dump-frontend ./override
# Dumped 28 frontend files to ./override (janux 0.1.0, marker .janux-version)
```

### `janux rotate-key <NEW_KEY>`

Rotates the at-rest encryption key. Re-encrypts every secret stored in the
database under a **new** AES-256 key: signing-key privates, social provider
secrets, TOTP secrets, API-key tokens, SCIM target bearer tokens, and the
mail/SMS driver `settings` blobs. Legacy plaintext rows (written before
encryption at rest existed) are upgraded to ciphertext on the way through.

The **old key** is whatever `encryption_key` currently says in the config;
`NEW_KEY` is the new one — 64 hex chars:

```console
NEW_KEY=$(openssl rand -hex 32)
janux rotate-key "$NEW_KEY"
# Rekeyed 1 tenant(s): 1 signing key(s), 2 provider secret(s), 0 TOTP secret(s), 0 API key(s), 0 SCIM target(s), 1 driver setting(s); 0 legacy plaintext row(s) upgraded.
# IMPORTANT: set encryption_key to the NEW value in your config now — the database no longer decrypts with the old key.
```

After a successful run you **must** put `NEW_KEY` into the config (or
`JANUX__encryption_key`) before the next boot — the database no longer
decrypts with the old key. If rows were not decryptable under the old key
(wrong old key in the config, or tampered/corrupt rows), they are **skipped**
loudly on stderr and left untouched — never double-encrypted. Fix the old key
and re-run, or re-enroll the affected records by hand.

Use this on key compromise, staff turnover, or any scheduled rotation policy.
Rotation is inherently cold: the server holds the DB lock, so the
sequence is *stop → rotate-key → update config → start*.

## When to use which

| You want to… | Command | Notes |
|---|---|---|
| Run janux (the everyday case) | `janux [--config <file>]` | Config + `database_url` + `encryption_key` required; see [`config.md`](config.md) |
| Rebrand / customize the hosted pages or email | `janux dump-frontend <DIR>` | Scaffold only — then edit files and point `pages_dir` at the dir; no rebuild needed. [Guide](frontend-customization.md) |
| Rotate the encryption key (compromise, policy, migration) | `janux rotate-key <NEW_KEY>` | Cold: stop server → rotate-key → put the NEW key in the config → start |
| Check what a command does / its flags | `janux --help`, `janux <cmd> --help`, `janux help <cmd>` | — |
| Check the binary version | `janux --version` | Also printed in the `dump-frontend` marker and result line |

Rule of thumb: **no subcommand = serve; subcommand = do one thing and exit.**
Everything else (tenants, users, domains, roles, API keys, SCIM) is runtime
state managed through the admin API / hosted admin UI, not the CLI.

## Dev-only binaries (not shipped in the Docker image)

`cargo build` produces extra binaries under `src/bin/` that are development
tools, not part of the operational CLI:

| Binary | Purpose |
|---|---|
| `cargo run --bin openapi` | Prints the OpenAPI spec generated from the compiled router to stdout (`just openapi` regenerates `frontend/openapi.json` and the TS client; the Dockerfile uses it to build a spec-matched frontend). |
| `cargo run --bin toasty` | Interactive database shell (toasty-cli) hardwired to `turso:data/janux.db` — inspect tables while developing. |

The Docker image ships **only** `/usr/local/bin/janux`.

## Calling the CLI from the Docker image

The image ([`Dockerfile`](../Dockerfile)) contains just the `janux` binary at
`/usr/local/bin/janux`, runs as the unprivileged user `janux` (UID/GID
`10001`, no login shell), `WORKDIR /app`, declares `VOLUME /app/data`, and
its `CMD` is plain `janux`. Config is expected to be **bind-mounted at
`/app/config` as a directory** (a missing single file would silently become
an empty directory), and must be readable by UID `10001`.

### Server

Override the command to select the config explicitly (the documented pattern —
plain `janux` would look for `/app/janux.toml`):

```yaml
# docker compose
services:
  auth:
    image: ghcr.io/afmkt/janux:latest
    command: ["janux", "--config", "/app/config/janux.toml"]
    volumes:
      - ./config:/app/config:ro
      - janux-data:/app/data
    ports:
      - "8080:8080"
```


Env overrides work the same as on the host — pass them with `-e` /
`environment:` (e.g. `JANUX__encryption_key`, `JANUX__database_url`). Note
that a local-file `database_url` (e.g. `turso:./data/janux.db`) resolves
inside the container, so that path must live in the `/app/data` volume.

### Cold subcommands via `docker compose run`

`docker compose run` starts a one-off container from the service definition —
same image, same volume mounts, same UID — and exits with the command's exit
code. This is how you run `rotate-key` without rebuilding anything:

```console
# 1. Stop the server: it holds the database's exclusive lock.
docker compose stop auth

# 2. Generate the new key FIRST and keep it — you must write it into the
#    config in step 4 (an inline $(openssl rand -hex 32) would be lost).
NEW_KEY=$(openssl rand -hex 32) && echo "NEW_KEY=$NEW_KEY"

# 3. Rotate the key with the same config + data mounts the service uses.
docker compose run --rm auth \
  janux --config /app/config/janux.toml rotate-key "$NEW_KEY"

# 4. Put the NEW key into ./config/janux.toml (or your env), then:
docker compose up -d auth
```

`dump-frontend` needs no config or database and the stack can keep running —
but its output directory must exist and be **writable by UID 10001** inside
the container: bind-mount a host directory and chown it once:

```console
mkdir -p override && sudo chown 10001:10001 override
docker compose run --rm -v "$PWD/override:/out" auth \
  janux dump-frontend /out
# edit ./override on the host, then serve it via pages_dir (see
# frontend-customization.md) — or mount it into the running stack.
```

(The `-v` flag on `docker compose run` adds an extra mount on top of the
service's own volumes; with plain `docker run --rm` pass the same
`--config`/volume flags directly.)

### Gotchas

- **Volume ownership**: an *empty* named volume mounted at `/app/data`
  inherits the image's `10001:10001` ownership on first use. A volume written
  by an old root-running image needs a one-off fix:
  `docker run --rm -v <volume>:/data debian:bookworm-slim chown -R 10001:10001 /data`.
- **Cold commands print their report on stdout and logs on stderr** — both
  land in `docker compose logs` / the `docker run` output; the report line
  (`Rekeyed …` / `Dumped …`) is the machine-readable part.
- **The image's `HEALTHCHECK` only applies to the server** — a cold run
  exits, and `docker compose run` output is not health-monitored.
- **Config file permissions**: anything bind-mounted into `/app/config` must
  be readable by UID `10001` (`chmod a+r` or matching ownership), or the
  server/subcommand exits `FATAL` on load.
