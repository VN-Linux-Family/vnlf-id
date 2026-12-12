import { webcrypto } from 'node:crypto'
import { cloudflareTest, readD1Migrations } from '@cloudflare/vitest-plugin'
import { defineConfig } from 'vitest/config'

// A throwaway ES256 key for tests; the real ones are Worker secrets.
async function testKey() {
  const pair = await webcrypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify'])
  const jwk = await webcrypto.subtle.exportKey('jwk', pair.privateKey)
  return { ...jwk, kid: 'test-key-1', alg: 'ES256', use: 'sig' }
}

export default defineConfig(async () => {
  const migrations = await readD1Migrations('./migrations')
  return {
    plugins: [
      cloudflareTest({
        wrangler: { configPath: './wrangler.json' },
        miniflare: {
          bindings: {
            TEST_MIGRATIONS: migrations,
            ISSUER: 'https://id.test',
            VNLF_SOCIAL_URL: 'https://vnlf.test',
            SIGNING_KEYS: JSON.stringify([await testKey()]),
            CLIENT_SECRETS: JSON.stringify({ 'apps-site': 'apps-secret', 'vnlf-social': 'vnlf-secret' }),
            IP_HASH_SALT: 'test-salt',
            DEV_CLIENTS: '1',
            LEGACY_VERIFY_SECRET: 'legacy-secret',
            RESEND_API_KEY: 'test-resend-key',
            GOOGLE_CLIENT_ID: 'g-client',
            GOOGLE_CLIENT_SECRET: 'g-secret',
            DISCORD_CLIENT_ID: 'd-client',
            DISCORD_CLIENT_SECRET: 'd-secret',
          },
        },
      }),
    ],
    test: { include: ['test/**/*.test.ts'], setupFiles: ['./test/apply-migrations.ts', './test/outbound.ts'] },
  }
})
