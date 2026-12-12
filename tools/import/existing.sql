-- What VNLF ID already holds, for a second import run:
--   npx wrangler d1 execute vnlf-id-db --remote --json --file tools/import/existing.sql > existing.json
SELECT 'user' AS k, id AS a, email AS b, username AS c FROM users
UNION ALL
SELECT 'legacy', user_id, source || ':' || legacy_id, NULL FROM legacy_ids;
