import {
  openapiApikeyAdminList,
  openapiApikeyAdminMint,
  openapiApikeyAdminRevoke,
  openapiApikeyList,
  openapiApikeyMint,
  openapiApikeyRevoke,
} from '../../api'
import type { PageCallResult } from '../api'

/**
 * The body a caller supplies to mint a key: a lifetime in seconds, an optional
 * role subset, and a REQUIRED label — the key's handle within the tenant,
 * unique per `(label, tenant)` (an expired label owned by the caller rotates
 * in place; a live/revoked label collides with a 409). Both the self-service
 * and admin mints take this shape; the admin path additionally carries the
 * target `name` — added here, not by the caller.
 */
export interface ApikeyMintRequest {
  lifetime_seconds: number | null
  roles: string[] | null
  label: string
}

/**
 * One API-key surface for a chosen target user, hiding the admin-vs-self endpoint
 * split behind a single verb set. The admin endpoints take the target `name` in
 * the request body, so an admin may list, mint, and revoke *any* user's keys; the
 * self-service endpoints act on the session's own user. A key minted for a target
 * carries a subset of *that user's* privileges.
 */
export interface ApikeySurface {
  list: () => Promise<PageCallResult>
  mint: (req: ApikeyMintRequest) => Promise<PageCallResult>
  revoke: (id: string) => Promise<PageCallResult>
}

/**
 * Build the surface for `target`. When `isAdmin`, every verb routes to the
 * admin endpoints, carrying `name: target`; otherwise to the self-service
 * endpoints, where `target` is ignored and the caller's own keys are acted on.
 */
export function apikeySurface(isAdmin: boolean, target: string): ApikeySurface {
  if (isAdmin) {
    return {
      list: () =>
        openapiApikeyAdminList({
          query: { limit: 200, offset: 0 },
          body: { identifier: target },
        }),
      mint: (req) => openapiApikeyAdminMint({ body: { ...req, identifier: target } }),
      revoke: (id) => openapiApikeyAdminRevoke({ body: { id, identifier: target } }),
    }
  }
  return {
    list: () => openapiApikeyList({ query: { limit: 200, offset: 0 } }),
    mint: (req) => openapiApikeyMint({ body: req }),
    revoke: (id) => openapiApikeyRevoke({ body: { id } }),
  }
}
