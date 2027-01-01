//! Common helpers for integration and e2e tests.
//!
//! Provides `TestEnv` which auto-starts a Janux server in a subprocess
//! with a temporary data dir, governed by `tests/test_config.toml`.
#![allow(dead_code)] // shared helper surface; each test target uses a subset

use std::process::{Child, Stdio};
use std::sync::LazyLock;
use tempfile::TempDir;

/// Scratch backing dir for the test process's revocation-store singleton
/// (see `provision_admin_session`) — must outlive every TestEnv.
static PROVISION_STORE_DIR: LazyLock<TempDir> =
    LazyLock::new(|| tempfile::tempdir().expect("provision store tempdir"));
static PROVISION_STORE_INIT: tokio::sync::OnceCell<()> = tokio::sync::OnceCell::const_new();

/// Occupy the process-wide revocation-store singleton with the scratch dir.
/// MUST run before any test-local `Storage::init` on a temp data dir: the
/// singleton holds a clone of the db handle for the PROCESS lifetime, and a
/// store claimed by a temp data dir would pin that dir's file lock against
/// every subprocess (cold commands, spawned servers) — the same race
/// `provision_sessions` handles. Idempotent (OnceCell), shared with the
/// suite's provisioning.
pub async fn init_revocation_store_scratch() {
    PROVISION_STORE_INIT
        .get_or_init(|| async {
            crate::jwt::InvalidJwt::init_global(PROVISION_STORE_DIR.path())
                .await
                .expect("scratch revocation store");
        })
        .await;
}

pub struct TestEnv {
    pub base_url: String,
    pub admin_token: Option<String>,
    /// A session for the seeded `user@test.local` (only the `user` role) —
    /// the deny-path principal: valid token, insufficient roles (G-28).
    pub user_token: Option<String>,
    /// A session for the seeded `dcr@test.local` (only the `dcr` role) —
    /// the RFC 7591 registration principal: valid token, holds exactly the
    /// role `POST /register` guards with.
    pub dcr_token: Option<String>,
    /// The running server's data dir — for on-disk assertions (e.g. the
    /// shared `janux.db`, and the absence of the old per-tenant `backups/`).
    data_dir: std::path::PathBuf,
    encryption_key: String,
    _child: Option<Child>,
    _temp_dir: TempDir,
}

impl Drop for TestEnv {
    fn drop(&mut self) {
        if let Some(mut child) = self._child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

/// Parsed test configuration sourced from `tests/test_config.toml`.
#[derive(Debug, Clone)]
struct TestConfig {
    base_port: u16,
    encryption_key: String,
}

// ─── Load tests/test_config.toml ──────────────────────────────────────────────

fn load_test_config() -> TestConfig {
    let config_path = "tests/test_config.toml";
    let content = std::fs::read_to_string(config_path).unwrap_or_default();

    // Try to parse server.port first, fall back to bind.port, then default 18092
    let port: u16 = extract_toml_value(&content, "server.port")
        .or_else(|| extract_toml_value(&content, "bind.port"))
        .unwrap_or(18092);

    let encryption_key = extract_toml_value(&content, "encryption_key").unwrap_or_else(|| {
        String::from("abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789")
    });

    TestConfig {
        base_port: port,
        encryption_key,
    }
}

/// The encryption key every test env boots with (`tests/test_config.toml`).
/// Tests that provision fixtures in-process must use the SAME key: the
/// process-wide `setup_encryption_key` is first-call-wins, and a mismatched
/// key would silently change which key the "old key" assertions exercise.
pub fn test_encryption_key() -> String {
    load_test_config().encryption_key
}

/// Allocate a free port for a TEST-OWNED server (the shared suite server
/// uses `pick_port` off `base_port`; this is for standalone boots like the
/// rekey e2e's post-rotation verification server).
pub fn pick_free_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("ephemeral port");
    let port = listener.local_addr().expect("local addr").port();
    drop(listener);
    port
}

/// Minimal TOML value extractor — reads the first match for a given key.
fn extract_toml_value<T: std::str::FromStr>(content: &str, key: &str) -> Option<T> {
    for line in content.lines() {
        let line = line.trim();
        if line == key
            || (line.len() > key.len() + 1
                && line.starts_with(key)
                && line.as_bytes()[key.len()] == b'=')
        {
            return line
                .split('=')
                .nth(1)?
                .trim()
                .trim_matches('"')
                .trim()
                .parse()
                .ok();
        }
    }
    None
}

// ─── TestEnv implementation ───────────────────────────────────────────────────

impl TestEnv {
    /// Get the base URL string.
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    pub async fn health_check(&self) -> bool {
        let resp = reqwest::Client::new()
            .get(format!("{}/api/v1/healthy", self.base_url))
            .timeout(std::time::Duration::from_secs(5))
            .send()
            .await
            .ok();

        if let Some(data) = resp
            && let Ok(v) = data.json::<serde_json::Value>().await
        {
            return v["ok"] == true;
        }
        false
    }

    /// Wait until the server is healthy.
    pub async fn await_healthy(&self, max_secs: u64) -> bool {
        let client = reqwest::Client::new();
        let url = format!("{}/api/v1/healthy", self.base_url);
        for _ in 0..max_secs * 10 {
            match client.get(&url).send().await {
                Ok(resp) if resp.status().is_success() => return true,
                _ => tokio::time::sleep(std::time::Duration::from_millis(100)).await,
            }
        }
        false
    }

    /// Create a new test environment.
    ///
    /// Always auto-starts a Janux server using `tests/test_config.toml` settings,
    /// allocating an available port starting from the configured base port.
    pub async fn new() -> Self {
        Self::start(false, false).await
    }

    /// Create a test environment whose server trusts `X-Forwarded-*` headers
    /// (`trust_forwarded_headers = true`) — the deployment mode used behind a reverse
    /// proxy such as Caddy `forward_auth`.
    pub async fn new_trust_forwarded_headers() -> Self {
        Self::start(true, false).await
    }

    /// Create a test environment with a REAL admin bearer token (H8).
    ///
    /// The old `login_admin` posted a wrong-shaped body and always fell
    /// back to a placeholder string, so every "authenticated" test was
    /// actually exercising the 401 path behind `assert!(resp.is_ok())`.
    ///
    /// Provisioning runs BEFORE the server starts (the shared DB is
    /// exclusively locked while a process holds it) and does what a
    /// deploying operator must do after seeding: seed the tenant from the
    /// same config the server would use, create its first signing key
    /// (seeding deliberately creates none), and mint sessions for the
    /// seeded `root@test.local` (root+admin — tenant/* policies bind
    /// `root`, the rest `admin`), `user@test.local` (deny path) and
    /// `dcr@test.local` (the RFC 7591 registration principal). The server
    /// then starts with seeding disabled and simply loads the provisioned
    /// data dir.
    pub async fn new_with_auth() -> Self {
        Self::start(false, true).await
    }

    async fn start(trust_forwarded_headers: bool, provision: bool) -> Self {
        let config = load_test_config();
        let temp_dir = tempfile::tempdir().expect("temp dir");
        let port = pick_port(&config);
        let data_dir = temp_dir.path().join("data");

        let mut admin_token = None;
        let mut user_token = None;
        let mut dcr_token = None;
        let server_config_path = if provision {
            // Seed + key + session in THIS process, then hand the server a
            // config without a seed block so it cannot double-seed (policy
            // rows have a unique constraint — a second seed would fail
            // startup).
            let seed_config =
                build_test_config(temp_dir.path(), port, &config.encryption_key, false, true);
            let (admin, user, dcr) =
                provision_sessions(&data_dir, &seed_config, &config.encryption_key)
                    .await
                    .unwrap_or_else(|e| {
                        panic!(
                            "janux-test: failed to provision test sessions: {e:#} — \
                             authenticated integration tests cannot run"
                        )
                    });
            // Allow the libSQL (turbo/turso) file lock held by the toasty
            // pool to be released back to the OS before the janux subprocess
            // opens the same file.  Without this, a race with the test
            // harness's own storage drop can leave the lock held and the
            // subprocess panics at `database.rs:598` with "File is locked
            // by another process".  150 ms on a clean host is more than
            // enough; on a busy CI the toasty connection drop might take
            // slightly longer.
            tokio::time::sleep(std::time::Duration::from_millis(150)).await;
            println!(
                "janux-test: provisioned seed + signing key + real admin, user-role and dcr sessions"
            );
            admin_token = Some(admin);
            user_token = Some(user);
            dcr_token = Some(dcr);
            build_test_config(
                temp_dir.path(),
                port,
                &config.encryption_key,
                trust_forwarded_headers,
                false,
            )
        } else {
            build_test_config(
                temp_dir.path(),
                port,
                &config.encryption_key,
                trust_forwarded_headers,
                true,
            )
        };

        let child = spawn_server(&server_config_path)
            .expect("Failed to auto-start janux server — try: 'cargo build --bin janux'");

        if !wait_for_health(port).await {
            panic!("Janux server started but never became healthy. Check logs above.");
        }

        TestEnv {
            base_url: format!("http://127.0.0.1:{port}"),
            admin_token,
            user_token,
            dcr_token,
            data_dir,
            encryption_key: config.encryption_key.clone(),
            _child: Some(child),
            _temp_dir: temp_dir,
        }
    }

    /// The server's data directory (the single shared `janux.db`) — for
    /// on-disk assertions.
    pub fn data_dir(&self) -> &std::path::Path {
        &self.data_dir
    }
}

/// Seed the tenant, create its first signing key and mint the test
/// sessions — all through the janux lib, before the server process exists.
/// Returns `(admin_token, user_token, dcr_token)`: the admin session drives
/// the happy paths; the user-role session is the deny-path principal (G-28 —
/// a VALID token with insufficient roles must get 403, not 401/200); the
/// dcr session holds exactly the `dcr` role — the RFC 7591 registration
/// principal.
async fn provision_sessions(
    data_dir: &std::path::Path,
    seed_config: &std::path::Path,
    encryption_key: &str,
) -> anyhow::Result<(String, String, String)> {
    // Same key for every env (tests/test_config.toml); the setter is
    // process-wide first-call-wins and errors on later calls.
    let _ = crate::crypto::setup_encryption_key(encryption_key);
    // Occupy the process-wide revocation-store singleton with a SCRATCH dir
    // BEFORE `Storage::init`: the singleton outlives this function (and every
    // test in the process), so it must not hold the env data dir's janux.db —
    // the server subprocess started later opens that file. The test-path store
    // opens janux.db in this scratch dir instead (on the process-lifetime
    // runtime, G-127).
    PROVISION_STORE_INIT
        .get_or_init(|| async {
            crate::jwt::InvalidJwt::init_global(PROVISION_STORE_DIR.path())
                .await
                .expect("scratch revocation store");
        })
        .await;

    let cfg = crate::server::JanuxConfig::load_from(
        seed_config.to_str().expect("config path utf-8"),
    )?;
    let mut storage = crate::db::Storage::init(data_dir).await?;
    storage = storage.seed(&cfg).await?;
    let mut tenant = storage
        .tenant_by_id("test-tenant")
        .ok_or_else(|| anyhow::anyhow!("seeded tenant 'test-tenant' missing"))?;
    tenant.key_create("localhost", "key1").await?;
    // Credential-first: seeded accounts are keyed by their external id
    // (the seed name), and sessions are minted BY ID.
    async fn issue(tenant: &mut crate::db::Tenant, name: &str) -> anyhow::Result<String> {
        let id = tenant.user_by_external_id(name).await?.id;
        tenant
            .authenticate_jwt_by_id(
                &std::collections::HashSet::new(),
                "http://localhost",
                "localhost",
                id,
                120,
            )
            .await
    }
    let token = issue(&mut tenant, "root@test.local").await?;
    let user_token = issue(&mut tenant, "user@test.local").await?;
    let dcr_token = issue(&mut tenant, "dcr@test.local").await?;
    // `storage`/`tenant` drop here, releasing the shared DB handle so the
    // server process can open it exclusively-clean on boot.
    Ok((token, user_token, dcr_token))
}

// ─── Port allocation and server startup ────────────────────────────────────────

fn is_port_available(port: u16) -> bool {
    std::net::TcpListener::bind(format!("127.0.0.1:{port}")).is_ok()
}

/// Allocate an available port starting from the configured base port.
fn pick_port(config: &TestConfig) -> u16 {
    let seed: u32 = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .subsec_nanos();

    const PORT_RANGE: u16 = 20000;
    const MAX_ATTEMPTS: u32 = 5000; // avoids infinite loop safety net

    for i in 0..MAX_ATTEMPTS {
        let port: u16 = config
            .base_port
            .wrapping_add(((seed as u16).wrapping_add((i as u16) * 7919u16)) % PORT_RANGE);
        if is_port_available(port) {
            return port;
        }
    }
    panic!("No available port found in range");
}

/// The janux binary path. Resolution order: `JANUX_BIN` (CI points this at
/// the `janux-build` artifact — one release binary shared by the test tiers
/// and the image assembly), then a local release build, then the debug
/// build. The last two build on demand so a fresh checkout never fails on a
/// missing binary; every subprocess-based test (the shared suite server, cold
/// subcommands like `rekey`) goes through here.
pub fn janux_binary() -> std::path::PathBuf {
    if let Ok(from_env) = std::env::var("JANUX_BIN") {
        return std::path::PathBuf::from(from_env);
    }
    let release = std::path::PathBuf::from("./target/release/janux");
    if release.exists() {
        return release;
    }
    let bin = std::path::PathBuf::from("./target/debug/janux");
    if !bin.exists() {
        std::process::Command::new("cargo")
            .args(["build", "--bin", "janux"])
            .stderr(Stdio::null())
            .stdout(Stdio::null())
            .output()
            .expect("Failed to build janux");
    }
    bin
}

/// Spawn a janux server subprocess for the given config file. Output is
/// forwarded to per-run temp files (see below); the returned `Child` is the
/// caller's to kill.
pub fn spawn_server(config_path: &std::path::Path) -> Result<Child, String> {
    println!("janux-test: using config at {}", config_path.display());

    // The binary loads ONLY the config passed via `--config` (the default
    // `./janux.toml` is REPLACED, not layered under it), so the repo-root dev
    // config can never leak its [[seed]] block into a test data dir.
    let tag = uuid::Uuid::new_v4().simple();
    // Forward the child's output to a temp file so server startup failures
    // are diagnosable. A real file (instead of Stdio::piped()) avoids the OS
    // pipe-buffer cap that previously blocked the janux subprocess on a full
    // pipe, producing spurious "never became healthy" panics.
    let out_file = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(format!("/tmp/janux-test-{}.out", tag))
        .unwrap_or_else(|_| {
            std::fs::OpenOptions::new()
                .append(true)
                .create(true)
                .open("/tmp/janux-server.out")
                .unwrap()
        });
    let err_file = std::fs::OpenOptions::new()
        .append(true)
        .create(true)
        .open(format!("/tmp/janux-test-{}.err", tag))
        .unwrap_or_else(|_| {
            std::fs::OpenOptions::new()
                .append(true)
                .create(true)
                .open("/tmp/janux-server.err")
                .unwrap()
        });
    let child = std::process::Command::new(janux_binary())
        .args(["--config", config_path.to_str().unwrap()])
        .stdin(Stdio::null())
        .stdout(Stdio::from(out_file))
        .stderr(Stdio::from(err_file))
        .spawn()
        .map_err(|e| format!("Failed to start janux: {e}"))?;

    println!(
        "janux-test: server started (log tag {}) {}",
        tag,
        config_path.display()
    );
    Ok(child)
}

/// Build a temporary server config. `include_seed` controls whether the
/// server seeds the tenant itself (plain envs) or loads an already
/// provisioned data dir (authenticated envs — double-seeding would trip
/// the policy unique constraint and fail startup).
fn build_test_config(
    tmp_dir: &std::path::Path,
    port: u16,
    encryption_key: &str,
    trust_forwarded_headers: bool,
    include_seed: bool,
) -> std::path::PathBuf {
    let seed_block = if include_seed {
        format!(
            r#"
[[seed]]
name = "test-tenant"
domains = [{{ id = "localhost", cors = [] }}]
# Roles must be declared before users reference them: user_add_role no
# longer creates unknown roles (api-consolidation Step 4). `scim` and
# `dcr` join the catalog so the seeded tenant mirrors bootstrap_tenant's
# builtin set.
roles = ["root", "admin", "scim", "dcr", "user", "guest"]
# The seeded tenant gets ONLY the policies listed here (bootstrap_tenant's
# standard set applies to runtime-created tenants), so mirror it — with an
# empty list the protect hoop default-denies every admin endpoint and the
# "authenticated" integration tests silently exercise nothing (H8).
policies = [
{policies}
]
users = [
    # root+admin: tenant/* policies bind `root`, the rest bind `admin` —
    # an operator session needs both to walk the whole admin surface.
    {{ external_id = "root@test.local", active = true, roles = ["root", "admin"] }},
    {{ external_id = "admin@test.local", active = true, roles = ["admin"] }},
    {{ external_id = "user@test.local", active = true, roles = ["user"] }},
    # The RFC 7591 registration principal: holds exactly the role
    # POST /register guards with — nothing else.
    {{ external_id = "dcr@test.local", active = true, roles = ["dcr"] }},
]

[seed.resend]
from = "test@test.com"
resend_key = "test-key"
template = "./email/email-template.html"
verify_url = "http://localhost/login"
# Dead address: email ceremonies fail closed and FAST in tests instead of
# calling the real Resend API with a dummy key.
base_url = "http://127.0.0.1:1"

[seed.alisms]
api_secret = "test-secret"
api_key = "test-key-api"
template_code = "TEST_123"
sign_name = "Test"
region_id = "cn-shanghai"
endpoint = "dysmsapi.aliyuncs.com"
"#,
            policies = seed_policy_rows("localhost")
        )
    } else {
        String::new()
    };

    let config_content = format!(
        r#"database_url = "turso:{data_dir}/janux.db"
encryption_key = "{encryption_key}"
trust_forwarded_headers = {trust_forwarded_headers}
# Test-only knob: widen the per-IP quotas so the single-IP shared-server
# suite does not 429 itself as it exercises the auth subtree (the
# rate-limiter is still wired and reachable, just not tripped by the run).
disable_rate_limits = true
# Test-only: declares the NON-production posture — the example-key gate and
# the production coercions (on_conflict / disable_rate_limits) key off debug.
debug = true
# M-9: the product default is captcha-on for NEW tenants; the harness opts
# out so the dispatch ceremonies stay testable without solving a PoW (the
# captcha gating itself is covered by e2e/captcha_flow.rs, which flips the
# per-tenant switch).
captcha_default_enabled = false

[bind]
address = "127.0.0.1"
port = {port}
{seed_block}"#,
        data_dir = tmp_dir.join("data").to_string_lossy(),
    );

    // Distinct file names so the provisioned env's seed config and server
    // config can coexist in one temp dir.
    let file_name = if include_seed {
        "seed_config.toml"
    } else {
        "test_config.toml"
    };
    let config_path = tmp_dir.join(file_name);
    std::fs::write(&config_path, &config_content).expect("Failed to write test config");
    config_path
}

/// Legacy TOML policy rows for the seeded test tenant. These mirror the old
/// per-endpoint RBAC catalog; the built-in admin/scim/self surface is now the
/// CODE TIER (guarded by role-middleware in router.rs / scim.rs), so these
/// rows are vestigial for built-in routes — they only exercise the policy
/// engine, which still owns tenant-DEFINED resources.
fn seed_policy_rows(domain: &str) -> String {
    const ROOT: &[&str] = &[
        "/api/v1/admin/tenant/list",
        "/api/v1/admin/tenant/create",
        "/api/v1/admin/tenant/delete",
    ];
    const ADMIN: &[&str] = &[
        "/api/v1/admin/domain/list",
        "/api/v1/admin/domain/create",
        "/api/v1/admin/domain/delete",
        "/api/v1/admin/user/list",
        "/api/v1/admin/user/create",
        "/api/v1/admin/user/activate",
        "/api/v1/admin/user/delete",
        "/api/v1/admin/user/add_role",
        "/api/v1/admin/user/remove_role",
        "/api/v1/admin/email/remove",
        "/api/v1/admin/email/attach",
        "/api/v1/admin/mobile/remove",
        "/api/v1/admin/mobile/attach",
        "/api/v1/admin/mobile/attach/verify",
        "/api/v1/admin/passkey/remove",
        "/api/v1/admin/social/remove",
        "/api/v1/admin/user/roles",
        "/api/v1/admin/role/list",
        "/api/v1/admin/role/create",
        "/api/v1/admin/role/delete",
        "/api/v1/admin/provider/list",
        "/api/v1/admin/provider/create",
        "/api/v1/admin/provider/delete",
        "/api/v1/admin/policy/list",
        "/api/v1/admin/policy/create",
        "/api/v1/admin/policy/delete",
        "/api/v1/admin/key/list",
        "/api/v1/admin/key/jwks",
        "/api/v1/admin/key/create",
        "/api/v1/admin/key/delete",
        "/api/v1/admin/key/retire",
        "/api/v1/admin/totp/list",
        "/api/v1/admin/totp/remove",
        "/api/v1/admin/oauth2client/list",
        "/api/v1/admin/oauth2client/create",
        "/api/v1/admin/oauth2client/delete",
        "/api/v1/admin/oauth2client/meta",
        "/api/v1/admin/oidc/config",
        "/api/v1/admin/metrics",
    ];
    const USER: &[&str] = &[
        "/api/v1/admin/user/activate/self",
        "/api/v1/admin/user/delete/self",
    ];
    let mut rows = Vec::new();
    for (role, paths) in [("root", ROOT), ("admin", ADMIN), ("user", USER)] {
        for p in paths {
            rows.push(format!(
                "    {{ domain = \"{domain}\", resource = \"{p}\", role = \"{role}\", source = \"Nothing\", target = \"Nothing\", mfa = false, allowed = true }},"
            ));
        }
    }
    rows.join("\n")
}

/// Wait for the server health endpoint.
///
/// Polls for up to 30s (60 attempts × 500ms) so that a slow CI host, a
/// just-killed sibling subprocess that has not closed its port yet, or a
/// toasty file-lock release that is still in flight cannot masquerade as a
/// real startup failure. The 15s default was too short on loaded machines.
pub async fn wait_for_health(port: u16) -> bool {
    let base = format!("http://127.0.0.1:{port}/api/v1/healthy");
    let client = reqwest::Client::new();
    for attempt in 0..60u32 {
        match client.get(&base).send().await {
            Ok(resp) if resp.status().is_success() => return true,
            _ => tokio::time::sleep(tokio::time::Duration::from_millis(500)).await,
        }
        if attempt % 10 == 9 {
            eprintln!("janux-test: waiting for health... ({}/60)", attempt + 1);
        }
    }
    false
}

// ─── Test helpers ──────────────────────────────────────────────────────────────

/// Generate a random test user name.
pub fn random_test_user_id() -> String {
    format!("test-user-{}", uuid::Uuid::new_v4().simple())
}

/// Generate a random domain for testing.
pub fn random_test_domain() -> String {
    format!("{}.test.local", uuid::Uuid::new_v4().simple())
}
