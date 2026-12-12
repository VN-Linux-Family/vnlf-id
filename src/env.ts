export type Env = {
  DB: D1Database
  LIMITS: KVNamespace
  BACKUPS: R2Bucket
  ISSUER: string
  DEV_CLIENTS?: string
  VNLF_SOCIAL_URL: string
  SIGNING_KEYS: string
  RESEND_API_KEY?: string
  GOOGLE_CLIENT_ID?: string
  GOOGLE_CLIENT_SECRET?: string
  DISCORD_CLIENT_ID?: string
  DISCORD_CLIENT_SECRET?: string
  CLIENT_SECRETS: string
  LEGACY_VERIFY_SECRET?: string
  IP_HASH_SALT: string
}
