type VnlfEnv = import('../src/env').Env
type D1Migrations = import('cloudflare:test').D1Migration[]

declare namespace Cloudflare {
  interface Env extends VnlfEnv {
    TEST_MIGRATIONS: D1Migrations
  }
}
