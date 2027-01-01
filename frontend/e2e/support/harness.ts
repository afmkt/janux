// Test harness for the browser-driven UI suite (G-165).
//
// The four SPAs (login / device / consent / admin) are embedded in the janux
// binary at compile time (rust-embed over `frontend/dist`) and served by the
// same process that answers their API. A real `janux` subprocess is started
// against a throwaway data dir, exactly like the Rust e2e tier's `TestEnv`, so
// the browser exercises the genuine serve + role-guard stack — not a mock.
//
// Magic-link email cannot reach a real inbox in CI, so `resend.base_url` is
// pointed at a tiny local capture server that records the last email and hands
// back the embedded ceremony link. This is the same seam the Rust mail unit
// tests use (`spawn_mock_resend`); here it lets a real browser click through a
// genuine login instead of the deleted password-era selectors.

import { spawn, type ChildProcess } from 'node:child_process';
import { createServer, type Server } from 'node:http';
import { existsSync, mkdirSync, rmSync, writeFileSync, readFileSync } from 'node:fs';
import { randomUUID } from 'node:crypto';
import { join, resolve } from 'node:path';
import process from 'node:process';

// Playwright executes this module with cwd = e2e/. Anchor everything at the
// repo root (two levels above this file), so janux, the frontend build, and a
// TMPDIR resolve the same way no matter what the runner's cwd is.
const REPO_ROOT = resolve(process.cwd(), '..');

// Playwright runs this module with cwd = e2e/. Anchor everything at the repo
// root (two levels up from this file so janux, frontend, and a TMPDIR live
// where we expect regardless of the runner's working directory).

// ─── Port allocation ──────────────────────────────────────────────────────────
// Free TCP port: bind 0, capture, release.
async function freePort(): Promise<number> {
   return new Promise((resolve, reject) => {
      const s = createServer();
      s.once('error', reject);
      s.listen(0, '127.0.0.1', () => {
         const addr = s.address();
         if (!addr || typeof addr === 'string') {
            s.close();
            reject(new Error('could not resolve a free port'));
             return;
           }
         s.close(() => resolve(addr.port));
         });
        });
  }

export interface EnvUrls {
    baseURL: string;
    mockUrl: string;
 }

// ─── Mock Resend endpoint ─────────────────────────────────────────────────────
// Accepts any delivery and records the last email; `GET /__link` returns the
// verify-link query string embedded in that email (`token=…` — the link is
// TOKEN-ONLY since credential-first D10) plus the recipient, which is what the
// login SPA consumes when a user follows the magic link.
class MockResend {
    private server: Server | null = null;
    private lastLink = '';
    private lastTo = '';

    async start(port: number): Promise<void> {
        this.server = createServer((req, res) => {
             if (req.url === '/__link') {
                res.writeHead(200, { 'content-type': 'application/json' });
                res.end(JSON.stringify({ link: this.lastLink, to: this.lastTo }));
                 return;
              }
            let body = '';
            req.on('data', (c) => {
                body += c;
                });
             req.on('end', () => {
                    // resend-rs posts `{ from, to, subject, html }`; the verify
                    // link lives in the html. Take everything after the first
                    // `?` in that link.
                 try {
                    const parsed = JSON.parse(body) as { html?: string; to?: string | string[] };
                    // The link is `…/log?token=…&…`; grab the query after it.
                     const m = parsed.html?.match(/token=[^"'<>\s]+/);
                     if (m) this.lastLink = m[0];
                    const to = Array.isArray(parsed.to) ? parsed.to[0] : parsed.to;
                    if (to) this.lastTo = to;
                    } catch {
                       // not JSON — ignore
                    }
                res.writeHead(200, { 'content-type': 'application/json' });
                res.end('{"id":"mock-' + randomUUID() + '"}');
              });
            });
        await new Promise<void>((resolve, reject) => {
             this.server!.once('error', reject);
             this.server!.listen(port, '127.0.0.1', () => resolve());
            });
    }

    async stop(): Promise<void> {
        if (!this.server) return;
        await new Promise<void>((resolve) => this.server!.close(() => resolve()));
        this.server = null;
    }
}

interface CapturedMail {
    link: string;
    to: string;
}

async function getLink(mockUrl: string): Promise<CapturedMail> {
    const res = await fetch(`${mockUrl}/__link`);
    const raw = (await res.text()) as string;
    return JSON.parse(raw) as CapturedMail;
}

// ─── Server health ────────────────────────────────────────────────────────────
async function waitForHealth(baseURL: string, timeoutMs = 30_000): Promise<void> {
    const deadline = Date.now() + timeoutMs;
    for (;;) {
         try {
            const res = await fetch(`${baseURL}/api/v1/healthy`);
            if (res.ok) {
                const body = (await res.json()) as { ok?: boolean };
                if (body.ok) return;
                }
           } catch {
              // server not up yet
           }
         if (Date.now() > deadline) throw new Error('janux did not become healthy in time');
        await new Promise((r) => setTimeout(r, 150));
      }
}

// ─── Test tenant config ───────────────────────────────────────────────────────
// Built-in admin/scim routes are the CODE TIER — they are guarded in
// `router.rs` / `scim.rs` by role membership, so the admin console is reachable
// as long as the admin user below holds the `admin`/`root` roles, regardless of
// the policy engine. The POLICY_ROWS here are therefore vestigial: they are
// kept only as a harmless exercise of the ENGINE tier (validate_jwt_for via
// /api/v1/verify) and to keep the seeded tenant shape parallel to a real
// janux.toml. The domain is `localhost` because the browser talks to
// `http://localhost:<port>`, so the Host header resolves the tenant by it.
const POLICY_ROWS: [string, string][] = [
    // root: cross-tenant lifecycle
     ['/api/v1/admin/tenant/list', 'root'],
      ['/api/v1/admin/tenant/create', 'root'],
       ['/api/v1/admin/tenant/delete', 'root'],
      // admin: everything inside its own tenant
      ['/api/v1/admin/domain/list', 'admin'],
       ['/api/v1/admin/domain/create', 'admin'],
        ['/api/v1/admin/domain/delete', 'admin'],
        ['/api/v1/admin/user/list', 'admin'],
         ['/api/v1/admin/user/create', 'admin'],
          ['/api/v1/admin/user/activate', 'admin'],
           ['/api/v1/admin/user/delete', 'admin'],
            ['/api/v1/admin/user/add_role', 'admin'],
             ['/api/v1/admin/user/remove_role', 'admin'],
             ['/api/v1/admin/user/default_roles', 'admin'],
              ['/api/v1/admin/email/remove', 'admin'],
              ['/api/v1/admin/email/attach', 'admin'],
              ['/api/v1/admin/mobile/remove', 'admin'],
              ['/api/v1/admin/mobile/attach', 'admin'],
              ['/api/v1/admin/mobile/attach/verify', 'admin'],
              ['/api/v1/admin/passkey/remove', 'admin'],
              ['/api/v1/admin/social/remove', 'admin'],
                   ['/api/v1/admin/user/roles', 'admin'],
                    ['/api/v1/admin/role/list', 'admin'],
                     ['/api/v1/admin/role/create', 'admin'],
                      ['/api/v1/admin/role/delete', 'admin'],
                       ['/api/v1/admin/provider/list', 'admin'],
                        ['/api/v1/admin/provider/create', 'admin'],
                         ['/api/v1/admin/provider/delete', 'admin'],
                          ['/api/v1/admin/policy/list', 'admin'],
                           ['/api/v1/admin/policy/create', 'admin'],
                            ['/api/v1/admin/policy/delete', 'admin'],
                             ['/api/v1/admin/key/list', 'admin'],
                              ['/api/v1/admin/key/jwks', 'admin'],
                              ['/api/v1/admin/key/create', 'admin'],
                               ['/api/v1/admin/key/delete', 'admin'],
                                ['/api/v1/admin/key/retire', 'admin'],
                                 ['/api/v1/admin/totp/list', 'admin'],
                                  ['/api/v1/admin/totp/remove', 'admin'],
                                   ['/api/v1/admin/oauth2client/list', 'admin'],
                                    ['/api/v1/admin/oauth2client/create', 'admin'],
                                     ['/api/v1/admin/oauth2client/delete', 'admin'],
                                      ['/api/v1/admin/oauth2client/meta', 'admin'],
                                       ['/api/v1/admin/oidc/config', 'admin'],
                                        ['/api/v1/admin/metrics', 'admin'],
                                        // user: self-service
                                        ['/api/v1/admin/user/activate/self', 'user'],
                                         ['/api/v1/admin/user/delete/self', 'user'],
                                         // scim: machine provisioning
                                         ['/scim/v2/Users', 'scim'],
                                          ['/scim/v2/Users/{id}', 'scim'],
];

function writeConfig(dataDir: string, port: number, mockUrl: string): string {
   const rows = POLICY_ROWS.map(
        ([resource, role]) =>
            `     { domain = "localhost", resource = "${resource}", role = "${role}", source = "Nothing", target = "Nothing", mfa = false, allowed = true },`,
        );
   const content = [
        'database_url = "turso:' + dataDir + '/janux.db"',
        'encryption_key = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"',
        'trust_forwarded_headers = false',
        // Test-only knob (same as tests/common.rs): the suite fires several
        // magic links per minute from one IP, past the 6/min auth quota.
        'disable_rate_limits = true',
        // Test-only: declares the NON-production posture — the production
        // coercions (on_conflict / disable_rate_limits) key off debug, so
        // without this the knob above is ignored and the tight 6/min auth
        // quota 429s the serial single-IP suite (same as tests/common.rs).
        'debug = true',
        // M-9: the product default is captcha-on for NEW tenants; the suite
        // opts out so the dispatch ceremonies stay clickable without solving
        // a PoW (captcha gating itself is covered by captcha.spec.ts, which
        // flips the per-tenant switch via the admin API).
        'captcha_default_enabled = false',
        '',
        '[bind]',
        'address = "127.0.0.1"',
        'port = ' + port,
        '',
        '[[seed]]',
        'name = "test-tenant"',
        'domains = [{ id = "localhost", cors = [] }]',
        'roles = ["root", "admin", "scim", "user", "guest"]',
        'policies = [',
        ...rows,
        ']',
        'users = [',
        '     { external_id = "admin", active = true, roles = ["root","admin","user"], email = "admin@example.com" },',
        '     { external_id = "user", active = true, roles = ["user"], email = "user@example.com" },',
        // Dedicated identities for the specs that must NOT share the
        // admin@example.com mailbox: the magic-link budget is 3 sends / 60 s
        // per RECIPIENT (`send_throttle_allows` in src/email.rs), and the
        // suite runs serially against ONE server in well under 60 s —
        // admin.spec's two signIn tests + clients.spec already spend
        // admin@example.com's whole window, so a fourth sign-in through that
        // mailbox 429s the suite. secadmin keeps captcha.spec off it;
        // loginuser keeps login.spec off it.
        '     { external_id = "secadmin", active = true, roles = ["admin"], email = "secadmin@example.com" },',
        '     { external_id = "loginuser", active = true, roles = ["admin"], email = "loginuser@example.com" }',
        ']',
        '',
        '[seed.resend]',
        'from = "noreply@example.com"',
        'resend_key = "re_test_key"',
        'template = ""',
        'verify_url = "http://localhost/login"',
        'base_url = "' + mockUrl + '"',
        '',
        '[seed.alisms]',
        'api_secret = "test_api_secret"',
        'api_key = "test_api_key"',
        'template_code = "TEST_12345"',
        'sign_name = "Test Company"',
        'region_id = "cn-shanghai"',
        'endpoint = "dysmsapi.aliyuncs.com"',
        '',
        ].join('\n');
   const path = join(dataDir, '..', 'config.toml');
   writeFileSync(path, content);
   return path;
}

// ─── Harness lifecycle ────────────────────────────────────────────────────────
export interface Harness {
    urls: EnvUrls;
    statePath: string;
    janux: ChildProcess;
    mock: MockResend;
    workdir: string;
    stop(): Promise<void>;
}

function binPath(): string {
   // Overridable so CI can point at a freshly compiled artifact; falls back
   // to a local release build, then the debug build — the same resolution
   // order as the Rust harness's `janux_binary()`.
   const fromEnv = process.env.JANUX_BIN;
   if (fromEnv) return fromEnv;
   // The harness runs from `frontend/`; the binary is at the repo root.
   const release = join(REPO_ROOT, 'target', 'release', 'janux');
   if (existsSync(release)) return release;
   return join(REPO_ROOT, 'target', 'debug', 'janux');
}

export async function startHarness(): Promise<Harness> {
   const [januxPort, mockPort] = await Promise.all([freePort(), freePort()]);
   const baseURL = 'http://localhost:' + januxPort;
   const mockUrl = 'http://127.0.0.1:' + mockPort;

   const workdir = join((process.env.TMPDIR ?? '/tmp'), 'janux-ui-' + randomUUID());
   mkdirSync(workdir, { recursive: true });
   const dataDir = join(workdir, 'data');
   mkdirSync(dataDir, { recursive: true });

   const mock = new MockResend();
   await mock.start(mockPort);

   const configPath = writeConfig(dataDir, januxPort, mockUrl);
   const janux = spawn(binPath(), ['-c', configPath], {
      cwd: REPO_ROOT,
      stdio: ['ignore', 'pipe', 'pipe'],
      env: process.env,
   });

   // Capture janux's I/O so a boot failure surfaces instead of timing out.
   let januxLog = '';
   janux.stdout?.on('data', (d) => {
      januxLog += d.toString();
       });
   janux.stderr?.on('data', (d) => {
      januxLog += d.toString();
       });
   janux.on('exit', (code, signal) => {
      januxLog += `\n[janux exited code=${code} signal=${signal}]`;
       });

   try {
      await waitForHealth('http://127.0.0.1:' + januxPort);
        } catch {
         janux.kill('SIGKILL');
         await mock.stop();
         throw new Error('janux did not become healthy:\n' + januxLog.slice(-2000));
        }

   const urls: EnvUrls = { baseURL, mockUrl };
   const statePath = join(REPO_ROOT, 'frontend', 'e2e', '.state.json');
   writeFileSync(statePath, JSON.stringify(urls));

   return {
        urls,
        statePath,
        janux,
        mock,
        workdir,
         stop(): Promise<void> {
            janux.kill('SIGKILL');
            return new Promise<void>((resolve) => {
                 if (janux.exitCode !== null) {
                    resolve();
                    } else {
                      janux.once('exit', () => resolve());
                   }
                }).then(() => mock.stop()).finally(() => {
                  rmSync(workdir, { recursive: true, force: true });
                  try {
                     rmSync(statePath, { force: true });
                     } catch {
                        // state file already gone
                     }
                });
            },
         };
}

// Read the env URLs written by globalSetup (a fresh process, so the running
// handles cannot be shared across the Playwright worker boundary).
export function readState(): EnvUrls {
   return JSON.parse(readFileSync(join(REPO_ROOT, 'frontend', 'e2e', '.state.json'), 'utf-8')) as EnvUrls;
}

export async function latestMagicLink(
   mockUrl: string,
   timeoutMs = 10_000,
   toEmail?: string,
): Promise<string> {
   const deadline = Date.now() + timeoutMs;
   let sawLink = false;
   while (Date.now() <= deadline) {
     const mail = await getLink(mockUrl);
     sawLink = mail.link.length > 0;
     // The mock keeps only the LAST link, so a later test must not pick up an
     // earlier test's stale one: `toEmail` narrows to this ceremony's mail
     // (the link URL itself is token-only — D10 — so the recipient is the
     // only per-ceremony signal).
     if (
       mail.link.includes('token=') &&
       (!toEmail || mail.to === toEmail)
     )
       return mail.link;
     await new Promise((r) => setTimeout(r, 100));
   }
   throw new Error('never received a magic link' + (sawLink ? ' (got a token-less link)' : ''));
}
