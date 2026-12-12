import { Hono } from 'hono'
import type { Env } from '../env'
import { publicJwks } from '../lib/keys'
import { SCOPES } from './tokens'

export const discovery = new Hono<{ Bindings: Env }>()

discovery.get('/.well-known/openid-configuration', (c) => {
  const iss = c.env.ISSUER
  c.header('Cache-Control', 'public, max-age=3600')
  return c.json({
    issuer: iss,
    authorization_endpoint: `${iss}/authorize`,
    token_endpoint: `${iss}/token`,
    userinfo_endpoint: `${iss}/userinfo`,
    jwks_uri: `${iss}/jwks.json`,
    revocation_endpoint: `${iss}/revoke`,
    end_session_endpoint: `${iss}/logout`,
    backchannel_logout_supported: true,
    backchannel_logout_session_supported: false,
    scopes_supported: SCOPES,
    response_types_supported: ['code'],
    response_modes_supported: ['query'],
    grant_types_supported: ['authorization_code', 'refresh_token', 'password'],
    subject_types_supported: ['public'],
    id_token_signing_alg_values_supported: ['ES256'],
    token_endpoint_auth_methods_supported: ['client_secret_basic', 'client_secret_post', 'none'],
    code_challenge_methods_supported: ['S256'],
    claims_supported: ['sub', 'email', 'email_verified', 'name', 'preferred_username', 'auth_time', 'nonce'],
    ui_locales_supported: ['vi', 'en'],
    authorization_response_iss_parameter_supported: true,
  })
})

// Short cache: during a key rotation the new key must be seen within 15 minutes.
discovery.get('/jwks.json', async (c) => {
  c.header('Cache-Control', 'public, max-age=300')
  return c.json(await publicJwks(c.env))
})
