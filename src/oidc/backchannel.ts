import type { Context } from 'hono'
import { clients } from '../clients'
import type { Env } from '../env'
import { signJwt } from '../lib/keys'

// OpenID Connect Back-Channel Logout 1.0 (design §3): when a password changes, the account is deleted or the person
// signs out everywhere, each client with a back-channel URI hears about it and ends its own sessions of the account.
// Best effort and short: a client that is down never stops the change here.
const EVENT = 'http://schemas.openid.net/event/backchannel-logout'
const TTL = 120
const TIMEOUT_MS = 5000

export type LogoutReason = 'password' | 'deleted' | 'signout'

type C = Context<{ Bindings: Env }>

export async function backchannelLogout(c: C, userId: string, reason: LogoutReason): Promise<void> {
  const targets = clients(c.env).filter((client) => client.backchannelLogout)
  await Promise.all(
    targets.map(async (client) => {
      try {
        const token = await signJwt(
          c.env,
          { aud: client.id, sub: userId, jti: crypto.randomUUID(), events: { [EVENT]: {} }, reason },
          TTL,
          'logout+jwt',
        )
        const res = await fetch(client.backchannelLogout!, {
          method: 'POST',
          headers: { 'content-type': 'application/x-www-form-urlencoded' },
          body: new URLSearchParams({ logout_token: token }),
          signal: AbortSignal.timeout(TIMEOUT_MS),
        })
        if (!res.ok) console.warn('backchannel logout refused', client.id, res.status)
      } catch (error) {
        console.warn('backchannel logout failed', client.id, error instanceof Error ? error.message : String(error))
      }
    }),
  )
}
