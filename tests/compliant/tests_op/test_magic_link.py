from harness.env import magic_link_login
from harness.jwtutil import unverified_claims
from harness.oidc import unique_user

# Was a module-wide strict xfail while seeded tenants had no signing key
# (G-136 enabler #3). The seed now creates one key per domain, so these
# ceremonies run for real.


def test_magic_link_signup_yields_session_jwt(janux_env):
    user = unique_user(janux_env.domain)
    jwt = magic_link_login(janux_env, user, user)
    claims = unverified_claims(jwt)
    # Credential-first: the magic link resolves the account from the verified
    # address and mints a session whose `sub` is the user UUID — the durable
    # identity. The old `username == email` assertion coupled this flow to
    # janux's JWT claim layout (the top-level `username` from serde flatten),
    # which credential-first is deliberately moving: nameless accounts carry
    # no username, and the claim only becomes a derived label in a later step.
    # Asserting a claim that is in flux would test the wrong thing; `sub` is
    # the stable one.
    assert claims.get("sub"), "session JWT must carry a subject"


def test_magic_link_signin_works_after_signup(janux_env):
    user = unique_user(janux_env.domain)
    magic_link_login(janux_env, user, user)
    jwt = magic_link_login(janux_env, user, user)
    claims = unverified_claims(jwt)
    assert claims.get("sub"), "session JWT must carry a subject"
