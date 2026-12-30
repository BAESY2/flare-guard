# flare-guard intel backend (stub)

An optional Cloudflare Workers + D1 backend for anonymous threat-intel
sharing. **v0.1 ships this as a stub**: the code is type-checked and its
validation is unit-tested in CI, but it has not been deployed, there is no
public endpoint, and the flare-guard client does not talk to any server
unless a user sets `intel.enabled = true` and an `intel.endpoint`.

API and privacy rules: [`docs/intel-api.md`](../docs/intel-api.md).

```
src/validate.ts   allowlist validation of pattern reports (no free text, no identifiers)
src/index.ts      Worker: POST /v1/patterns, GET /v1/patterns, GET /v1/health
schema.sql        D1 tables (patterns, daily_reports)
test/             node:test unit tests
```

## Develop

```
npm ci
npm run typecheck
npm test
```

## Deploy your own (untested in v0.1)

```
npx wrangler d1 create flare-guard-intel          # put the printed id into wrangler.toml
npx wrangler d1 execute flare-guard-intel --remote --file=schema.sql
npx wrangler deploy
```

Then, on the client:

```toml
[intel]
enabled = true
endpoint = "https://flare-guard-intel.<your-subdomain>.workers.dev"
```

Before exposing it: add Cloudflare rate-limiting rules, and keep request
logging off or scrubbed so that caller IP addresses are not retained.
