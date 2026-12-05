#!/usr/bin/env python3
"""
mock_idp.py — a minimal OpenID Connect IdP for testing janux's *social login*
(janux acts as the OAuth2 client of this upstream). Verified end-to-end against
janux: request -> /authorize -> verify -> redeem -> session.

Why a mock instead of real GitHub: janux's social authorize request OMITS the
`redirect_uri` parameter (see note below), which GitHub/Google require, so they
refuse it. A mock that tolerates a missing redirect_uri closes the loop; a
STRICT=1 mock reproduces the GitHub 400.

Endpoints (issuer = http://127.0.0.1:$PORT):
  GET /.well-known/openid-configuration   discovery doc
  GET /.well-known/jwks.json              RSA public key (RS256)
  GET /authorize                          echoes state/nonce, redirects to
                                          redirect_uri (defaults to janux's
                                          callback when janux omits it)
  POST /token                             verifies PKCE + client_secret, returns
                                          a signed id_token + access_token

Env: PORT (default 9098), CLIENT_SECRET (default janux-secret),
     STRICT=1  -> require redirect_uri like a real IdP (demonstrates the bug)
     JANUX_CALLBACK  -> default callback when janux omits redirect_uri
"""
import http.server, json, urllib.parse, base64, os, time, sys
try:
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.hazmat.primitives import serialization
    import jwt  # PyJWT
except ImportError:
    sys.exit("pip install cryptography pyjwt")

PORT = int(os.environ.get("PORT", "9098"))
STRICT = os.environ.get("STRICT") == "1"
ISSUER = f"http://127.0.0.1:{PORT}"
JANUX_CALLBACK = os.environ.get("JANUX_CALLBACK",
                               "http://localhost:8080/api/v1/auth/social/mockp/verify")
CLIENT_SECRET = os.environ.get("CLIENT_SECRET", "janux-secret")

key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
pub = key.public_key().public_numbers()
def b64u(b: bytes) -> str: return base64.urlsafe_b64encode(b).rstrip(b"=").decode()
JWKS = {"keys": [{"kty": "RSA",
                  "n": b64u(pub.n.to_bytes((pub.n.bit_length() + 7) // 8, "big")),
                  "e": b64u(pub.e.to_bytes((pub.e.bit_length() + 7) // 8, "big")),
                  "kid": "mock-1", "alg": "RS256"}]}
CODES = {}  # code -> (client_id, nonce, challenge, redirect_uri)

class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass  # set QUIET=0 to see the request log

    def do_GET(self):
        p = urllib.parse.urlparse(self.path)
        if os.environ.get("QUIET", "1") != "1":
            print(f"GET {self.path}", flush=True)
        if p.path.startswith("/.well-known/openid-configuration"):
            return self._json({"issuer": ISSUER,
                               "authorization_endpoint": ISSUER + "/authorize",
                               "token_endpoint": ISSUER + "/token",
                               "jwks_uri": ISSUER + "/.well-known/jwks.json",
                               "response_types_supported": ["code"],
                               "subject_types_supported": ["public"],
                               "id_token_signing_alg_values_supported": ["RS256"]})
        if p.path in ("/.well-known/jwks.json", "/jwks"):
            return self._json(JWKS)
        if p.path == "/authorize":
            return self._authorize(p.query)
        self.send_response(404); self.end_headers()

    def _authorize(self, query):
        q = urllib.parse.parse_qs(query or "")
        st = q.get("state", [""])[0]; nonce = q.get("nonce", [""])[0]
        chal = q.get("code_challenge", [""])[0]; cid = q.get("client_id", [""])[0]
        rb = q.get("redirect_uri", [None])[0]
        if rb is None:
            if STRICT:
                return self._text(400, "redirect_uri required (GitHub/Google would refuse this)")
            rb = JANUX_CALLBACK
        code = b64u(os.urandom(16)).replace("=", "")
        CODES[code] = (cid, nonce, chal, rb)
        u = urllib.parse.urlparse(rb)
        loc = f"{u.scheme}://{u.netloc}{u.path}?code={code}&state={urllib.parse.quote(st)}"
        self.send_response(302); self.send_header("Location", loc); self.end_headers()

    def do_POST(self):
        p = urllib.parse.urlparse(self.path)
        if p.path != "/token":
            self.send_response(404); self.end_headers(); return
        n = int(self.headers.get("Content-Length", 0))
        q = dict(urllib.parse.parse_qsl(self.rfile.read(n).decode() or ""))
        code = q.get("code", ""); cid = q.get("client_id", "")
        sec = q.get("client_secret", ""); v = q.get("code_verifier", "")
        e = CODES.get(code)
        if e is None:
            return self._text(400, "bad code")
        if cid and sec != CLIENT_SECRET:
            return self._text(401, "bad client_secret")
        if e[2]:  # PKCE
            exp = b64u(__import__("hashlib").sha256(v.encode()).digest()).replace("=", "")
            if exp != e[2]:
                return self._text(400, "pkce mismatch")
        now = int(time.time())
        id_token = jwt.encode(
            {"iss": ISSUER, "sub": "gh-user-1", "aud": cid or "mockp",
             "exp": now + 3600, "iat": now, "nonce": e[1],
             "email": "gh@example.com", "email_verified": True},
            key, algorithm="RS256", headers={"kid": "mock-1"})
        access = b64u(os.urandom(24)).replace("=", "")
        self._json({"access_token": access, "token_type": "Bearer",
                    "id_token": id_token, "expires_in": 3600})

    def _json(self, o):
        b = json.dumps(o).encode()
        self.send_response(200); self.send_header("Content-Type", "application/json")
        self.end_headers(); self.wfile.write(b)

    def _text(self, c, t):
        b = t.encode(); self.send_response(c)
        self.send_header("Content-Type", "text/plain"); self.end_headers()
        self.wfile.write(b)

if __name__ == "__main__":
    http.server.HTTPServer(("127.0.0.1", PORT), Handler).serve_forever()
