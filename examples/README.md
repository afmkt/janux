# Janux examples

Each subdirectory is a self-contained, runnable scenario — open its `README.md`
and follow the quickstart (usually `docker compose up -d --build`).

| scenario | what it demonstrates |
| -------- | -------------------- |
| [`oauth2-provider-client/`](oauth2-provider-client/README.md) | Two janux instances across two hostnames: A acts as an OIDC/OAuth2 **provider**, B signs in as an **OAuth2 client** ("Continue with janux-a") — plus forward-auth gating of a static app and a local Mailpit inbox. |

Adding a new scenario? Give it its own subdirectory with a `README.md`
(quickstart included) and register it in the table above.