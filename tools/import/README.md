# Importing the two user lists

Merge rules: [design §2.1](../../docs/design.md). Every output file holds password hashes or emails:
keep them in a private folder with mode 600, never in the repo, and delete them after the import.

1. Apps site (D1):
   `npx wrangler d1 execute vnlf-db --remote --json --command "SELECT id, email, password_hash, salt, display_name, email_verified, created_at FROM users" > apps.json`
2. VNLF Social (Postgres, on its server):
   `\copy (SELECT u.id, u.email_normalized, u.password_hash, u.status, p.username_normalized, p.display_name, u.created_at FROM users u JOIN profiles p ON p.user_id = u.id) TO 'vnlf.csv' CSV HEADER`
   `\copy (SELECT provider, provider_user_id, user_id, email FROM oauth_accounts) TO 'links.csv' CSV HEADER`
3. What VNLF ID already holds (skip on the very first run):
   `npx wrangler d1 execute vnlf-id-db --remote --json --file tools/import/existing.sql > existing.json`
4. `node tools/import/run.mjs --apps apps.json --vnlf vnlf.csv --links links.csv --existing existing.json --out import.sql`
   It prints counts only.
5. `npx wrangler d1 execute vnlf-id-db --remote --file import.sql`

Running it again later only adds what is new: inserts skip existing rows, usernames are set only where free.
A VNLF user that an earlier run brought in without its password hash (an export without `password_hash`)
gets the hash on a later run, under the same email check rule, unless the account has set its own password
since (that replaces every password it had). `existing.sql` lists each account's credential sources for this.
When something merges into an account already here whose email is not confirmed, that account's own
sign-in ways get the email check, its sessions end and its refresh tokens are revoked (the count is
printed as `existing_ways_flagged`).
