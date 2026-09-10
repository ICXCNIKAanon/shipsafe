# ShipSafe monitoring API

Node.js 20+ service for optional error and performance monitoring. Build with `npm ci && npm run build` in this directory, then `npm start`. Use HTTPS for any remote deployment. `GET /health` is public.

## Project access credentials

Monitoring reports and source maps may contain private paths, stack traces, application details, and source code. A public project ID is a routing identifier; it is **not** a credential. The following routes require a bearer token authorized for the requested project:

- `GET /v1/errors/:projectId`
- `GET /v1/errors/:projectId/:errorId/status`
- `POST /v1/errors/:projectId/:errorId/resolve`
- `GET /v1/performance/:projectId`
- `GET /v1/api-errors/:projectId`
- `POST /v1/sourcemaps`
- `POST /v1/sourcemaps/batch`

For source-map uploads, the token must match `project_id` in the JSON body. Resolution updates are also scoped to the URL project in the database. Source-map requests are limited to 11 MiB including the JSON envelope. Protected responses use `Cache-Control: private, no-store`.

The server reads `SHIPSAFE_PROJECT_TOKEN_HASHES`, a JSON object mapping each authorized project ID to an array of lowercase SHA-256 token digests. It accepts one to five digests per project so tokens can rotate. Missing, empty, or malformed configuration fails closed with **503**. Missing credentials return **401**; unregistered tokens and tokens for a different project return **403**.

### Provisioning and rollout

1. Verify the owner of each project outside the public API. Generate a separate cryptographically random token with at least 32 random bytes for that owner. Store and share it through your approved secret manager. Do not place it in browser code, a repository, logs, a URL, or a monitoring event.
2. Compute its SHA-256 digest in a trusted environment. With `SHIPSAFE_API_TOKEN` securely injected into that process, `node -e 'process.stdout.write(require("node:crypto").createHash("sha256").update(process.env.SHIPSAFE_API_TOKEN).digest("hex"))'` outputs only the digest.
3. Store the registry as the API deployment's `SHIPSAFE_PROJECT_TOKEN_HASHES` environment setting. Its shape is `{"your-project-id":["<64-character-lowercase-sha256-digest>"]}`. Replace the placeholder with the actual digest; the example is deliberately invalid configuration.
4. Give the raw token only to the verified project owner. Set `SHIPSAFE_API_TOKEN` in the shell or MCP server environment used by the updated CLI. Verify an authorized read against that owner's project and a rejected read against a synthetic unauthorized project before rollout.
5. Deploy the API with the registry. Roll out client configuration before or together with the API change. Remove retired digests to revoke access; up to five active digests allow a transition window.

Existing CLI clients already send `config.licenseKey` as a bearer value on production-error, resolution-status, and source-map requests. An **independently verified, issued, sufficiently random** existing license key can preserve those clients when its digest is explicitly provisioned for the correct project. The current `/v1/license/validate` endpoint only checks key format; its response does **not** prove purchase, ownership, or permission and is never used for monitoring authorization. Do not register an arbitrary key merely because this endpoint accepts it.

The updated CLI prioritizes `SHIPSAFE_API_TOKEN`, then retains the legacy license-key bearer fallback. Its public project configuration must not contain the raw access token. A new npm CLI release is needed for the environment variable support; existing clients can use the explicitly registered legacy key mechanism during migration.

### Compatibility and remaining scope

Without provisioned credentials, previously unauthenticated report reads, resolve operations, and source-map uploads stop working after this security change. They intentionally do not fall back to project-ID access. No customer records, project IDs, or credentials are discovered or generated automatically during deployment.

Browser event ingestion (`POST /v1/events`) remains a public write-only collector keyed by a project ID, as required by the existing monitoring snippet. Do not give a browser snippet a read token. Its identifier can be observed by visitors, so rate limits and filtering cannot prove event authenticity; treat incoming events as untrusted. CORS preflight and health checks remain public. This change does not implement billing verification, customer identity management, or a self-service credential portal.

For deployment operators, `SHIPSAFE_CORS_ORIGIN` limits permitted browser origins, `SHIPSAFE_DB_PATH` selects the SQLite file, and `PORT` defaults to 3747. CORS is not an authorization control. Configure persistent storage and retention appropriate for the data you collect.

## Verification

`npm test` exercises both authorized route behavior and missing credentials, malformed configuration, cross-project reads, rejected source-map writes, credential rotation, and cross-project resolution. `npm run build` typechecks and emits the service.
