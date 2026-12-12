# VNLF ID

One account for every VNLF service, at `https://id.vietnamlinuxfamily.net`: an OpenID Connect provider on a
Cloudflare Worker with D1, KV and R2. Design: [docs/design.md](docs/design.md).

```sh
npm install
npm test            # Worker tests, run inside workerd with local D1/KV/R2
npm run test:tools  # import tool tests (Node)
npx wrangler dev    # local server
```
