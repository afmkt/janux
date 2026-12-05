#!/usr/bin/env python3
"""
rp_client.py — exercise janux as an OAuth2 / OIDC *provider* (you are the Relying
Party). Verified against a live janux.

Two directions of OAuth2, both covered here:
  (1) provider surface  : janux mints tokens for a registered client
  (2) social login      : janux federates to an upstream IdP  -> see mock_idp.py

Usage
-----
  # 0. register the client ONCE (needs an admin session JWT; see README below)
  python3 rp_client.py register --client-id my-rp --secret s3cr3t-value \
      --redirect-uri http://127.0.0.1:8000/callback \
      --grant-types "authorization_code refresh_token client_credentials" \
      --scopes "openid email profile scim"

  # 1. machine-to-machine, NO login needed (fully scripted):
  python3 rp_client.py machine --client-id my-rp --secret s3cr3t-value --scope scim

  # 2. interactive authorization_code + PKCE (you log in + consent in a browser;
  #    this script runs the local callback that catches the code):
  python3 rp_client.py code --client-id my-rp --secret s3cr3t-value \
      --redirect-uri http://127.0.0.1:8000/callback --port 8000

  # 3. introspect / revoke a token (client auth required, RFC 7662/7009):
  python3 rp_client.py introspect --client-id my-rp --secret s3cr3t-value --token <AT>
  python3 rp_client.py revoke     --client-id my-rp --secret s3cr3t-value --token <AT>

The client's redirect_uri MUST be registered at register time; the code+PKCE
callback below is only useful for `code` mode. janux is multi-tenant by Host, so
point --base at the tenant's host (default http://localhost:8080).
"""
import argparse, base64, hashlib, http.server, json, os, secrets, sys, threading, urllib.parse
try:
    import requests
except ImportError:
    sys.exit("pip install requests")

# ── helpers ────────────────────────────────────────────────────────────────
def admin_jwt(base, name="admin", email="admin@example.com", capture="http://127.0.0.1:9099"):
    """Get an admin session JWT via the magic-link ceremony. Requires the janux
    seed mail backend to point at a capture server (see mock_idp.py / a resend
    stub). Returns the JWT, or None if the capture is unreachable."""
    requests.post(f"{base}/api/v1/auth/email/request",
                  json={"name": name, "email": email},
                  headers={"Host": "localhost"})
    try:
        q = requests.get(f"{capture}/__link").json()
        token = dict(urllib.parse.parse_qsl(q))["token"]
        r = requests.post(f"{base}/api/v1/auth/email/verify",
                          json={"token": token, "name": name, "email": email},
                          headers={"Host": "localhost"})
        return r.json().get("jwt")
    except Exception as e:
        print(f"[warn] could not fetch admin JWT via capture: {e}", file=sys.stderr)
        return None

def b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()

def jwks_public_jwt(payload: dict, kid: str = "k"):
    """Sign a bearer-style JWT payload with the janux JWKS (RS256). For a real
    id_token just decode it; this helper decodes the *payload* without a key."""
    return payload

def decode_unverified(jwt: str) -> dict:
    """Decode a JWT payload without verifying (janux issues RS256; use the JWKS
    endpoint to verify in production)."""
    p = jwt.split(".")[1]
    p += "=" * (-len(p) % 4)
    return json.loads(base64.urlsafe_b64decode(p))

# ── admin API (client management) ──────────────────────────────────────────
def register(base, jwt, client_id, secret, redirect_uri, grant_types, scopes,
             auth_method="client_secret_post"):
    if not jwt:
        sys.exit("register needs an admin JWT (set JANUX_ADMIN_JWT or use --admin-jwt)")
    r = requests.post(f"{base}/api/v1/admin/oauth2client/create",
                      headers={"Host": "localhost", "Authorization": f"Bearer {jwt}",
                               "Content-Type": "application/json"},
                      json={"client_id": client_id, "secret": secret,
                            "redirect_uris": redirect_uri, "grant_types": grant_types,
                            "response_types": "code",
                            "token_endpoint_auth_method": auth_method,
                            "default_scopes": scopes})
    print(json.dumps(r.json(), indent=2))

# ── provider surface ────────────────────────────────────────────────────────
def post_token(base, **fields):
    r = requests.post(f"{base}/token", headers={"Host": "localhost"}, data=fields)
    print(json.dumps(r.json(), indent=2)); return r.json()

def machine(base, client_id, secret, scope="scim"):
    print("== client_credentials ==")
    d = post_token(base, grant_type="client_credentials", client_id=client_id,
                   client_secret=secret, scope=scope)
    if "access_token" not in d:
        return
    at = d["access_token"]
    print("\n== introspect (active) ==")
    print(json.dumps(requests.post(f"{base}/introspect", headers={"Host": "localhost"},
                                   data={"token": at, "client_id": client_id,
                                         "client_secret": secret}).json(), indent=2))
    print("\n== revoke ==")
    r = requests.post(f"{base}/revoke", headers={"Host": "localhost"},
                      data={"token": at, "client_id": client_id, "client_secret": secret})
    print("revoke ->", r.status_code, "(RFC 7009: empty 200 on success)")
    print("\n== introspect after revoke ==")
    print(json.dumps(requests.post(f"{base}/introspect", headers={"Host": "localhost"},
                                   data={"token": at, "client_id": client_id,
                                         "client_secret": secret}).json(), indent=2))

def code_flow(base, client_id, secret, redirect_uri, port, scopes="openid profile",
              auth_method="client_secret_post"):
    """authorization_code + PKCE. A local server catches the redirect; you open
    the printed URL in a browser to log in + consent."""
    verifier = b64u(secrets.token_bytes(32)).replace("=","")
    challenge = b64u(hashlib.sha256(verifier.encode()).digest()).replace("=","")
    state = b64u(secrets.token_bytes(16)).replace("=","")
    box = {}
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            q = dict(urllib.parse.parse_qsl(urllib.parse.urlparse(self.path).query))
            box.update(q)
            self.send_response(200); self.end_headers()
            self.wfile.write(b"Auth complete - you can close this tab.")
        def log_message(self, *a): pass
    srv = http.server.HTTPServer(("127.0.0.1", port), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    url = (f"{base}/authorize?response_type=code&client_id={client_id}"
           f"&redirect_uri={urllib.parse.quote(redirect_uri, safe='')}"
           f"&scope={scopes.replace(' ','%20')}&state={state}"
           f"&code_challenge={challenge}&code_challenge_method=S256")
    print("== OPEN THIS IN A BROWSER (log in + consent) ==")
    print(url, flush=True)
    print("[waiting for redirect ...]", flush=True)
    while "code" not in box:
        threading.Event().wait(0.5)
    if box.get("state") != state:
        sys.exit(f"state mismatch: {box.get('state')} != {state} (CSRF)")
    print("== /token ==")
    d = post_token(base, grant_type="authorization_code", code=box["code"],
                   redirect_uri=redirect_uri, client_id=client_id,
                   **({"client_secret": secret} if auth_method != "none" else {}),
                   code_verifier=verifier)
    srv.shutdown()
    if "access_token" not in d:
        return
    print("\n== /userinfo ==")
    r = requests.get(f"{base}/userinfo", headers={"Host": "localhost",
                     "Authorization": f"Bearer {d['access_token']}"})
    print(json.dumps(r.json(), indent=2))
    if "id_token" in d:
        print("\n== id_token (decoded, unverified) ==")
        print(json.dumps(decode_unverified(d["id_token"]), indent=2))

def introspect(base, client_id, secret, token):
    r = requests.post(f"{base}/introspect", headers={"Host": "localhost"},
                      data={"token": token, "client_id": client_id, "client_secret": secret})
    print(json.dumps(r.json(), indent=2))

def revoke(base, client_id, secret, token):
    r = requests.post(f"{base}/revoke", headers={"Host": "localhost"},
                      data={"token": token, "client_id": client_id, "client_secret": secret})
    print("revoke ->", r.status_code, "empty body = success (RFC 7009)")

# ── CLI ─────────────────────────────────────────────────────────────────────
def main():
    common = argparse.ArgumentParser(add_help=False,
        description="janux OAuth2 provider test harness")
    common.add_argument("--base", default=os.environ.get("JANUX_BASE", "http://localhost:8080"))
    common.add_argument("--client-id"); common.add_argument("--secret")
    common.add_argument("--scope", default="openid profile")
    common.add_argument("--redirect-uri", default="http://127.0.0.1:8000/callback")
    common.add_argument("--port", type=int, default=8000)
    common.add_argument("--grant-types", default="authorization_code refresh_token client_credentials")
    common.add_argument("--token"); common.add_argument("--admin-jwt", default=os.environ.get("JANUX_ADMIN_JWT"))
    p = argparse.ArgumentParser(parents=[common], description=common.description)
    sub = p.add_subparsers(dest="cmd", required=True)
    for c in ("register", "machine", "code", "introspect", "revoke"):
        sub.add_parser(c, parents=[common])
    a = p.parse_args()
    jwt = a.admin_jwt or admin_jwt(a.base)
    if a.cmd == "register":
        register(a.base, jwt, a.client_id, a.secret, a.redirect_uri, a.grant_types, a.scope)
    elif a.cmd == "machine":
        machine(a.base, a.client_id, a.secret, a.scope)
    elif a.cmd == "code":
        code_flow(a.base, a.client_id, a.secret, a.redirect_uri, a.port, a.scope)
    elif a.cmd == "introspect":
        introspect(a.base, a.client_id, a.secret, a.token)
    elif a.cmd == "revoke":
        revoke(a.base, a.client_id, a.secret, a.token)

if __name__ == "__main__":
    main()
