mod admin;
mod aliclient;
mod apikey;
mod audit;
mod cache;
mod captcha;
mod config;
mod cors;
mod crypto;
mod db;
mod dns;
mod domain;
mod driver;
mod dump;
mod email;
mod idp;
mod jwt;
mod jwt_decode;
mod key;
mod mailer;
mod oidc;
mod oidc_ext;
mod ops;
mod otp;
mod pages;
mod passkey;
mod policy;
mod provision;
mod role;
mod router;
mod scim;
mod seed;
mod server;
mod social;
mod tenant;
mod totp;
mod user;
mod utils;
mod verify;

// Two-tenant isolation regression suite (roadmap P0-2): the audit's live
// probe — two tenants, ONE shared database, same-named roles, colliding
// external_ids — as a permanent test file. Test-only; compiled into the
// in-module suite (`JANUX_INTERNAL_TESTS=1 cargo test --bin janux`) and
// into nothing else (the #[path] harnesses do not declare it).
#[cfg(all(test, janux_internal_tests))]
mod tenancy_isolation;

use crate::server::JanuxConfig;
use crate::server::ServerState;
use clap::Parser;

/// CLI arguments parsed with clap derive.
#[derive(clap::Parser, Debug)]
#[command(name = "janux", version, about = "Janux authentication server")]
struct Cli {
    /// Path to the TOML configuration file (default: `./janux.toml`). The
    /// file must exist; `JANUX__*` env vars override individual values.
    #[arg(short, long, default_value = "./janux.toml")]
    config: std::path::PathBuf,

    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(clap::Subcommand, Debug)]
enum Commands {
    /// Dump the embedded frontend — pages AND the email template
    /// (email-template.html) — into DIR as a scaffold for page overrides, then exit
    /// (the server does NOT start). DIR is the tenant-level `pages_dir` root:
    /// root-level files are inherited by every domain, `{DIR}/{domain-id}/`
    /// subdirs customize one (name equal to the domain id exactly — see
    /// docs/frontend-customization.md). Prune to the files you want to override;
    /// serving is per-file with embedded fallback.
    DumpFrontend {
        /// Target directory (created if missing; existing files overwritten)
        dir: std::path::PathBuf,
    },
    /// Re-encrypt every at-rest secret (signing-key privates, social
    /// provider secrets, TOTP secrets, API-key tokens, SCIM target
    /// secrets, driver `settings` blobs — mail/SMS credentials) under a
    /// NEW encryption key, then exit (the server does NOT start). COLD
    /// operation: stop the server first. The current `encryption_key` from
    /// the config is the OLD key; after a successful run you MUST replace it
    /// with the new one or nothing decrypts at the next boot. Legacy
    /// plaintext rows are upgraded to ciphertext on the way through
    /// (G-150/H-6).
    Rekey {
        /// New encryption key: 64 hex chars (32 bytes), e.g. `openssl rand -hex 32`
        new_key: String,
    },
    /// Mint a long-lived API key for an existing user and print the token to
    /// stdout (the ONLY line — metadata goes to stderr, so
    /// `janux mint … 2>/dev/null` pipes straight into a secret store). COLD
    /// operation: stop the server first — the database is locked while janux
    /// runs. The key is recorded in the API-key registry (list/revoke as
    /// usual) and carries the user's roles, or the requested subset (no
    /// escalation). Out-of-band bootstrap for the session-gated mint endpoint:
    /// there is no session to stamp, so the operator's shell IS the proof
    /// (same trust model as `rekey`).
    Mint {
        /// Domain whose tenant owns the user.
        domain: String,
        /// Username of the key's owner (a seeded or SCIM-created user).
        username: String,
        /// Roles the key should carry — must be a subset of the user's roles;
        /// none requested → the full set.
        roles: Vec<String>,
        /// Issuer URL stamped into the token. Verification compares `iss`
        /// byte-for-byte against the client-visible `<scheme>://<host>[:<port>]`,
        /// so this MUST be the URL clients actually reach janux at (e.g.
        /// `https://auth.example.com`), not an internal one. Default:
        /// `http://<domain>`.
        #[arg(long)]
        issuer: Option<String>,
        /// Requested lifetime in seconds, clamped into [1 hour, 1 year];
        /// default: the 1-hour minimum.
        #[arg(long)]
        lifetime: Option<i64>,
        /// REQUIRED label for the registry entry — unique per tenant, what
        /// `list` shows and what a mail config references via `api_key_label`.
        #[arg(long)]
        label: String,
    },
    /// Print the JWKS (public keys only) to stdout for a PostgREST-style
    /// verifier, then exit (the server does NOT start). With no DOMAIN the
    /// set of EVERY tenant is exported (with a warning); with
    /// DOMAIN only that domain's owning tenant is exported. PostgREST consumes
    /// it via `jwt-secret = "@jwks.json"` (it does not fetch JWKS over HTTP).
    /// The private signing key is never emitted.
    Jwks {
        /// Domain name restricting the export to that domain's owning tenant.
        /// Omit to export every tenant.
        domain: Option<String>,
    },

    /// Export every tenant's users, credentials and machine config to a
    /// `janux-dump/1` TOML bundle for migration to another auth system,
    /// then exit (the server does NOT start). COLD operation: stop the
    /// server first. The output classifies each factor as portable /
    /// repro / advisory. With --secrets --yes the encrypted fields are
    /// decrypted and emitted in the clear; without it every
    /// secret-bearing field is redacted to a sentinel and the dump is
    /// still usable -- it just carries the metadata a target needs to
    /// re-provision.
    Dump {
        /// Restrict the dump to one registered domain's owning
        /// tenant. Omit to dump every tenant.
        #[arg(long)]
        domain: Option<String>,
        /// Include decrypted secret material (TOTP shared secrets,
        /// social provider client secrets, mail / SMS keys).
        /// Requires --yes.
        #[arg(long, default_value_t = false)]
        secrets: bool,
        /// Confirmation that --secrets may emit plaintext.
        /// Required when --secrets is set.
        #[arg(long, default_value_t = false)]
        yes: bool,
        /// Write to FILE instead of stdout. Default: stdout.
        #[arg(long)]
        output: Option<std::path::PathBuf>,
    },
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    // Cold subcommands (`mint`, `jwks`, `dump`, `rekey`, `dump-frontend`)
    // print machine-readable output on stdout; tracing's default fmt writer
    // is ALSO stdout, so INFO logs would interleave into it — and poison e.g.
    // `janux mint … 2>/dev/null`, whose contract is "stdout = the token
    // alone". Route logs to stderr for cold runs; the serving path (no
    // subcommand) keeps the historical stdout logging.
    if cli.command.is_some() {
        tracing_subscriber::fmt()
            .with_writer(std::io::stderr)
            .init();
    } else {
        tracing_subscriber::fmt().init();
    }

    if let Some(Commands::DumpFrontend { dir }) = &cli.command {
        match pages::dump_frontend(dir) {
            Ok(n) => {
                println!(
                    "Dumped {n} frontend files to {} (janux {}, marker {})",
                    dir.display(),
                    pages::version(),
                    pages::VERSION_MARKER
                );
                return;
            }
            Err(e) => {
                eprintln!("Failed to dump frontend to {}: {e}", dir.display());
                std::process::exit(1);
            }
        }
    }

    // The config file is ALWAYS passed via `--config` (default
    // `./janux.toml`) — one file, no layering, no env-var indirection. It
    // is REQUIRED: a typo or a missing bind mount must surface as a boot
    // error, not vanish into an empty config. `JANUX__*` env vars override
    // individual values.
    let config_arg = cli.config.to_string_lossy().to_string();
    let server_config: JanuxConfig = match JanuxConfig::load_from(&config_arg) {
        Ok(cfg) => cfg,
        Err(e) => {
            eprintln!(
                "FATAL: failed to load configuration from `{config_arg}`: {e}\n\
                 Create the file from the example template `examples/janux.example.toml`, \
                 or set `JANUX__*` env vars (e.g. JANUX__database_url, JANUX__encryption_key) \
                 to override individual values.",
            );
            std::process::exit(1);
        }
    };

    // database_url is REQUIRED and is the ONLY locator janux has for its
    // data — no fallback location exists. A MISSING value already failed
    // deserialization above; an EMPTY one (e.g. a stale `JANUX__database_url=`
    // in the environment) parses fine and must be refused here, before any
    // subcommand touches the database.
    if server_config.database_url.trim().is_empty() {
        eprintln!(
            "FATAL: database_url is empty — set it in janux.toml or the \
             JANUX__database_url env var (e.g. \"turso:./data/janux.db\" or \
             \"postgresql://user:pass@host:5432/janux\"); janux has no \
             fallback database location"
        );
        std::process::exit(1);
    }

    // JWKS export is a cold, read-only operation needing only the public key
    // material (never the encryption key), so run it before the encryption-key
    // requirement and before seeding the storage.
    if let Some(Commands::Jwks { domain }) = &cli.command {
        match db::export_jwks(domain.as_deref(), &server_config.database_url).await
        {
            Ok(()) => return,
            Err(e) => {
                eprintln!("JWKS export failed: {e:#}");
                std::process::exit(1);
            }
        }
    }

    // G-150: the example key is public knowledge — accepting it silently
    // would mean at-rest encryption protects nothing. P2-15: a config
    // declaring `run_env = "production"` is a HARD FAIL — a deployment that
    // forgot the gate must not boot with effectively-plaintext secrets at
    // rest; other environments keep the loud WARN. The environment is CONFIG
    // (explicit, reviewable, versioned with the deployment), not an env var
    // that is easy to forget to set.
    let is_production = server_config
        .run_env
        .as_deref()
        .is_some_and(|v| v.eq_ignore_ascii_case("production"));
    if server_config.encryption_key.as_deref()
        == Some("1234567812345678123456781234567812345678123456781234567812345678")
    {
        if is_production {
            eprintln!(
                "FATAL: encryption_key is the well-known example key from `janux.example.toml` \
                 and the config declares run_env = \"production\" — refusing to start with \
                 effectively-plaintext secrets at rest. Generate a fresh 32-byte hex key \
                 (e.g. `openssl rand -hex 32`)."
            );
            std::process::exit(1);
        }
        tracing::warn!(
            "encryption_key is the well-known example key from the example template `janux.example.toml` — \
             secrets at \
             rest are effectively plaintext. Generate a fresh 32-byte hex key (e.g. `openssl \
             rand -hex 32`) before any real deployment."
        );
    }

    if let Some(ref key) = server_config.encryption_key {
        crypto::setup_encryption_key(key).expect("failed to initialize encryption key");
    } else {
        eprintln!(
            "FATAL: encryption_key is not configured in server config \
             (set `encryption_key` in janux.toml or the JANUX__encryption_key env var)"
        );
        std::process::exit(1);
    }

    // G-150: key rotation runs AFTER the old key is installed (decryption
    // side) and BEFORE the server boots — it re-encrypts every at-rest
    // secret under the new key and exits.
    if let Some(Commands::Rekey { new_key }) = &cli.command {
        match db::rekey(&server_config.database_url, new_key).await
        {
            Ok(report) => {
                println!(
                    "Rekeyed {} tenant(s): {} signing key(s), {} provider secret(s), {} TOTP secret(s), {} API key(s), {} SCIM target(s), {} driver setting(s); {} legacy plaintext row(s) upgraded.",
                    report.tenants,
                    report.signing_keys,
                    report.provider_secrets,
                    report.totp_secrets,
                    report.api_keys,
                    report.scim_targets,
                    report.driver_settings,
                    report.legacy_upgraded
                );
                if report.skipped_undecryptable > 0 {
                    eprintln!(
                        "WARNING: {} row(s) were NOT decryptable under the old key and were \
                         SKIPPED (left untouched, never double-encrypted). Check that \
                         encryption_key in your config is the OLD key and re-run; a row still \
                         undecryptable under the correct old key is tampered/corrupt and must be \
                         re-enrolled by hand.",
                        report.skipped_undecryptable
                    );
                }
                println!(
                    "IMPORTANT: set encryption_key to the NEW value in your config now — \
                     the database no longer decrypts with the old key."
                );
                return;
            }
            Err(e) => {
                eprintln!("Rekey failed: {e:#}");
                std::process::exit(1);
            }
        }
    }

    // Cold mint: sign a long-lived API key for an existing user with the
    // domain's current signing key, record the registry row (the token is
    // stored ENCRYPTED, hence after the encryption key is installed), print
    // the token, and exit — the server never starts.
    if let Some(Commands::Mint {
        domain,
        username,
        roles,
        issuer,
        lifetime,
        label,
    }) = &cli.command
    {
        let default_issuer = format!("http://{domain}");
        let declared = issuer.as_deref();
        let issuer = declared.unwrap_or(default_issuer.as_str());
        if declared.is_none() {
            eprintln!(
                "warning: --issuer omitted; stamping {issuer}. Verification compares `iss` \
                 against the client-visible URL, so the key only verifies when clients reach \
                 janux at exactly this origin — pass --issuer <url> for anything else."
            );
        }
        match crate::apikey::cli_mint(
            &server_config.database_url,
            domain,
            username,
            roles,
            *lifetime,
            label,
            issuer,
        )
        .await
        {
            Ok(report) => {
                eprintln!(
                    "minted API key for '{}' on '{}' (tenant '{}'): issuer '{}', expires in {}s, registry id {}, label '{}'",
                    report.username,
                    report.domain,
                    report.tenant,
                    report.issuer,
                    report.expires_in,
                    report.id,
                    report.label
                );
                // stdout carries the token ALONE so it pipes cleanly.
                println!("{}", report.token);
                return;
            }
            Err(e) => {
                eprintln!("mint failed: {e:#}");
                std::process::exit(1);
            }
        }
    }

    // Cold dump: a read-only export of every tenant to a janux-dump/1
    // bundle for migration to another auth system. With --secrets the
    // in-process key (installed above) decrypts the at-rest material;
    // without it the dump is still produced with secrets redacted.
    // Exits after writing.
    if let Some(Commands::Dump {
        domain,
        secrets,
        yes,
        output,
    }) = &cli.command
    {
        // --secrets requires --yes so a typo can't silently print secrets
        // to a logged stdout / redirected file.
        if *secrets && !*yes {
            eprintln!("--secrets requires --yes (decrypting and printing secrets is not silent)");
            std::process::exit(2);
        }
        // D2: mail/SMS config comes from the tenant's DRIVER ROWS (the
        // database is the source of truth — a row may carry runtime admin
        // edits); this janux.toml's seed entries are the fallback for
        // tenants that never bootstrapped a row.
        let seed: &[crate::seed::TenantDTO] = server_config.seed.as_deref().unwrap_or(&[]);
        let report = dump::dump_database(
            &server_config.database_url,
            *secrets,
            domain.as_deref(),
            seed,
        )
        .await;
        let report = match report {
            Ok(r) => r,
            Err(e) => {
                eprintln!("Dump failed: {e:#}");
                std::process::exit(1);
            }
        };
        let text = match dump::to_toml(&report) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("TOML render failed: {e:#}");
                std::process::exit(1);
            }
        };
        let warn_groups = report.account_warnings.login_immediately.len()
            + report.account_warnings.login_after_social.len()
            + report.account_warnings.locked_out.len()
            + report.account_warnings.no_factor.len();
        match output {
            Some(path) => {
                std::fs::write(path, &text)
                    .unwrap_or_else(|e| panic!("failed write {}: {e:#}", path.display()));
                eprintln!(
                    "Wrote janux-dump/1 to {} ({} user(s), {} tenant(s), {} warning member(s))",
                    path.display(),
                    report.user_entries.len(),
                    report.tenant_configs.len(),
                    warn_groups
                );
            }
            None => print!("{text}"),
        }
        return;
    }

    let mut db = db::Storage::init_with_database(&server_config.database_url)
        .await
        .unwrap();
    db = db
        .seed(&server_config)
        .await
        .expect("Can not seed data from configuraion file");
    let state = ServerState::create_with(
        db,
        server_config.trust_forwarded_headers,
        server_config.forward_auth_redirect,
        &server_config,
    )
    .await
    .expect("Can not create server state");

    // G-126: durable back-channel logout worker — a 60 s sweep plus an
    // immediate wakeup whenever a logout queues deliveries. Replaces the
    // old detached 3-attempt task that lost notifications on restart or
    // any RP outage longer than a few seconds.
    tokio::spawn(crate::oidc_ext::run_backchannel_worker(state.clone()));

    // Outbound SCIM provisioning worker — drains the outbox the user/email
    // funnel writes (provision.rs). Same shape as the back-channel worker:
    // interval sweep plus an immediate wakeup for `scim/outbound/sync`.
    tokio::spawn(crate::provision::run_scim_provision_worker(state.clone()));

    // Hourly garbage collection of expired revocation records: keeps the
    // persistent InvalidJwt store and its in-memory cache bounded to the
    // live revocation set (revoked tokens and refresh-token families). The
    // store is a process-wide singleton, so the task borrows it directly —
    // no ServerState handle needed.
    tokio::spawn(async {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(3600));
        loop {
            interval.tick().await;
            if let Err(e) = jwt::InvalidJwt::global().gc().await {
                tracing::warn!(error = %e, "expired revocation records gc failed");
            }
        }
    });

    let item_config = state
        .load_server_config()
        .await
        .expect("Failed to load server config from database");

    // Install the debug switch before the router is built so every handler
    // sees it. When on, 401/403 responses carry the full failure reason —
    // invaluable while developing, so warn loudly: it leaks "which check
    // failed / which role is missing" to any client and must never stay on a
    // reachable host.
    let debug = server_config.debug.unwrap_or(false);
    crate::ops::set_debug(debug);
    if debug {
        tracing::warn!(
            "debug mode ON: error responses carry the full failure reason in \
             `detail` (which token check failed, which role is missing). This \
             leaks information to clients — turn it off (`debug = false` in \
             the config) before exposing this port."
        );
    }

    // M-9: install the captcha default for NEW tenants before the router is
    // built (existing TenantRecord rows keep their stored column value).
    crate::captcha::set_default_enabled(server_config.captcha_default_enabled);

    let disable_rate_limits = server_config.disable_rate_limits;
    let result = server_config
        .run(item_config, move || {
            // Inject ServerState by value (it is a cheap Arc clone). Do NOT
            // inject Arc<ServerState> — handlers obtain_mut::<ServerState>().
            router::api_with_doc(disable_rate_limits)
                .hoop(salvo::affix_state::inject(state.clone()))
        })
        .await;
    if let Err(e) = result {
        eprintln!("Critical Error: Server failed to start: {:?}", e);
        std::process::exit(1);
    }
}
