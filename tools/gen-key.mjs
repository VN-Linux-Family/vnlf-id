// Prints a new ES256 private JWK for SIGNING_KEYS. Pipe it straight into wrangler; never save it in the repo:
//   node tools/gen-key.mjs | jq -c '[.]' | npx wrangler secret put SIGNING_KEYS
// For a rotation, put the new key first and keep the old one second for 15 minutes.
import { webcrypto } from 'node:crypto'

const pair = await webcrypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify'])
const jwk = await webcrypto.subtle.exportKey('jwk', pair.privateKey)
const kid = `${new Date().toISOString().slice(0, 10)}-${Buffer.from(webcrypto.getRandomValues(new Uint8Array(4))).toString('hex')}`
process.stdout.write(JSON.stringify({ ...jwk, kid, alg: 'ES256', use: 'sig' }) + '\n')
