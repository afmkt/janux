# Roadmap: workload & agent authorization

> **Status: PROPOSED — declaration-side direction settled in the design discussion of
> 2027-01-01. No code written; nothing here is built yet. This records how janux
> would extend into workload/agent auth and why. Enforcement-side questions are
> deliberately out of scope and deferred.**

## The idea in one sentence

**janux stays the OAuth server it already is and speaks OAuth 2.x on the
declaration/management side of workload/agent auth** — enforcement belongs to other
components, and SPIFFE, if present at all, is a credential janux accepts at the door,
not a protocol janux implements.

## Context

janux is strong at human-facing auth: magic-link, passkey, TOTP, social sign-in,
OIDC/OAuth2 issuance, SCIM, RBAC, multi-tenancy. The pull to extend comes from a
concrete user need — **letting a user grant permission to an agent** that needs to
touch their resources, and **running an agent that serves the world**. Agents here
are mixed: some in-house, more third-party, and even an in-house agent can carry
third-party skills. That last detail is what makes it hard: it creates a delegation
chain (user → agent → skill) where a third-party skill could otherwise ride the
trusted agent's authority — the classic confused-deputy problem.

Two expansions were on the table:

- **Agent *authorization*** — delegation, consent, scopes: "what may this agent do,
  on whose behalf." OAuth-shaped; an extension of what janux already is.
- **Workload *identity*** — SVIDs, attestation: "is this really workload X." The
  SPIFFE territory; a different domain with different machinery, and a poor fit for
  the 1–100-person audience that can't operate a SPIRE-style control plane.

**This roadmap takes the first and defers the second.** The target user — a 1–100
person company engaging with global clients, with no dedicated security team, that
wants to own its auth rather than rent it — needs janux to *declare and manage*
access for agents, not to *be* their workload-identity platform or runtime.

## The core split: declaration vs enforcement

The decision that organizes everything else:

**janux owns policy *declaration and management*; enforcement belongs to other
components.** janux is control-plane, never data-plane — it is not in the request
path and does not gate traffic.

- **janux declares/manages:** identities (users, agents, skills), permissions
  (scopes, delegation rules), consent (grant/review/revoke), credential issuance,
  and lifecycle (rotate, revoke, audit).
- **Others enforce:** resource servers check a presented credential before allowing
  access; agent runtimes ensure skills present their own scoped credentials;
  gateways/proxies enforce at the edge.

This is the OAuth model generalized — janux already doesn't enforce for OIDC
clients; resource servers do. It also cleanly settles the "do we need an agent
runtime?" question: no runtime is required to make janux trustworthy, because janux
was never the enforcer.

## Decisions

| # | Decision | Rationale |
|---|----------|-----------|
| W1 | janux speaks **OAuth 2.x** on the declaration/management side of workload/agent auth. | The mainstream agent-auth ecosystem (MCP, the IETF agent drafts, Workload Authorization Grants) converged on OAuth 2.1 as the common language. janux is already an OAuth server, so this extends existing strength instead of inventing a new product. |
| W2 | **Split policy declaration (janux) from enforcement (other components).** janux is control-plane, never data-plane. | It's the proven OAuth issuer/enforcer split, generalized. Keeps janux out of the request path and out of runtime scope-creep. |
| W3 | **Token-carried policy is the default**; introspection is the escalation path for sensitive or revocation-critical checks. | Keeps janux out of the hot path while preserving immediate revocation where it matters. janux already has both seeds (scoped tokens; RFC 7662 introspection). |
| W4 | **SPIFFE is a client-auth *input*, not a protocol janux implements.** A workload holding an SVID authenticates via client assertion (RFC 7523) or mTLS (RFC 8705); janux stays a pure OAuth server. | Resolves the SPIFFE question without adopting SPIFFE: no Workload API, no attestation, no SPIRE. SPIFFE is just one credential janux is willing to accept. |
| W5 | The **user → agent → skill delegation chain** is carried by **Token Exchange (RFC 8693)**: a `subject_token` plus `actor_token` yield a composite token whose `act` claim records the delegation; nested `act` claims express the chain. | RFC 8693 is the standard delegation primitive and *records* the chain without enforcing it — which matches W2 exactly (janux declares, enforcers decide). |
| W6 | **Enforcement-side questions are deferred** — whether agent/skill credentials are shared or split, how enforcement happens, who runs it. | Out of scope for the declaration side; deferring collapses a lot of uncertainty into "not our problem yet." |

## The protocol stack

What janux would speak/serve for workload & agent auth:

- **Base: OAuth 2.1** — what MCP and the agent ecosystem build on.
- **Token Exchange (RFC 8693)** — the delegation chain (W5). **The one genuinely new
  endpoint.**
- **client_credentials** — an agent acting as itself, with no user behind it.
- **Dynamic Client Registration (RFC 7591)** — agents register. *(janux already has
  DCR, per-tenant opt-in, `dcr`-role gated.)*
- **Resource Indicators (RFC 8707)** — audience/resource binding.
- **Introspection (RFC 7662) + Revocation (RFC 7009)** — lifecycle. *(janux has both.)*
- **RAR — Rich Authorization Requests (RFC 9396)** — fine-grained scope requests.

**The delta for janux is small.** It already serves OIDC/OAuth2, DCR, introspection,
revocation, and SCIM. Token Exchange is the main addition; the rest extends what's
there.

## Where SPIFFE fits — and where it doesn't

SPIFFE was explored seriously and then set aside, and it's worth recording why, so
it isn't re-litigated:

- **Fits as client auth (W4):** a workload that already has a SPIFFE identity can use
  its JWT-SVID/X.509-SVID to authenticate to janux. There's an "OAuth SPIFFE client
  auth" draft and MCP's workload-identity-federation built on exactly this pattern.
- **Doesn't fit as janux's protocol:** the Workload API, attestation, and a
  SPIRE-style control plane are infra-heavy machinery the target audience can't
  operate, and they solve workload *identity*, which is the deferred expansion — not
  the authorization problem in front of us.

## Deliberately deferred / out of scope

- **Workload identity (the "step two" expansion):** SVID issuance, attestation,
  trust domains. Revisit only if a real service-to-service identity need appears.
- **An agent runtime / agent-shell:** janux declares policy; it does not run agents.
- **Enforcement mechanics:** credential share-vs-split, how enforcers validate, who
  hosts them.

## Open questions

Recorded so they're visible, not settled:

1. **One credential system or two?** Do agent/skill credentials ride the same
   issuance, tenancy, and revocation as human sessions, or fork into a parallel
   system?
2. **Does tenancy stretch?** A tenant is an org/domain today. Does an agent or a
   delegation chain get its own home, or live under a tenant?
3. **New surfaces?** Does agent auth need an SDK or a reference enforcer, or does
   janux stay purely a server others call?
4. **Does the ecosystem enforce?** Are the agent frameworks clients actually use
   capable of scoped delegation (per-skill tokens, token exchange), or would janux
   be issuing credentials nobody enforces correctly? If the latter, a reference
   enforcer starts looking necessary.
5. **Step one vs step two.** This roadmap commits to agent *authorization*. Whether
   janux ever takes the workload-*identity* step is open — that's the reshape, and
   it's a different product wearing the same name.