# TrustVault

TrustVault is a security-first private document sharing application. The first implementation milestone establishes a React/TypeScript client and an Express/TypeScript API backed by PostgreSQL and Prisma. Authorization is checked by the API on each document operation; file bytes are served through the API rather than a public storage URL.

## Current status

This is an in-progress implementation, not a deployed production service. Production storage, hosting, TLS, credentials, and independent security review still need to be configured. Do not put real confidential files in a local development instance.

## Development

Requirements: Node.js 20+, npm, and PostgreSQL 15+.

1. Copy `server/.env.example` to `server/.env` and set a unique `SESSION_SECRET` (32+ random bytes), `DATABASE_URL`, and storage directory.
2. Install each package's dependencies: `npm install`, `npm --prefix server install`, and `npm --prefix client install`.
3. Generate the Prisma client and apply migrations: `npm --prefix server run db:generate` then `npm --prefix server run db:migrate`.
4. Run `npm run dev` (API on port 4000, Vite on port 5173).
5. `npm run check`, `npm test`, and `npm run build` run type checks, audit unit tests, and production builds. PostgreSQL-backed security integration tests run when `TEST_DATABASE_URL` is set; the CI workflow provisions a temporary database for them.

For a separately hosted client and API, set the client build variable `VITE_API_BASE_URL` to the API origin. The API must set `CLIENT_ORIGIN` to the exact client origin. Production cookies use `Secure` and `SameSite=None`, so both origins must use HTTPS.

## Security design

- PostgreSQL is the source of truth for users, sessions, shares, and audit events.
- Passwords use Argon2id. Sessions use server-side PostgreSQL storage and an HttpOnly cookie.
- State-changing cookie-authenticated requests require a same-origin `Origin` and a session-bound CSRF token.
- Share permissions are `view` and `download`. A view share is rejected by download routes.
- Each document read resolves the current share from PostgreSQL. No signed or public object URLs are issued.
- File keys are generated independently from client filenames and files live outside the web root.
- Business mutations and their hash-chained audit event share one database transaction.
- Audit events cannot be changed or deleted through the API. A database trigger rejects row mutation.
- Administrator access to documents is read-only; ordinary users can inspect only their own document history and their own account events.

## Deployment status

The application has not been deployed. The current file adapter uses a private local directory for development; production requires private durable storage, production session secrets, TLS, a managed PostgreSQL database, and a restricted database role. Configure these services and run the migrations before exposing the app publicly.

See [THREATS.md](THREATS.md) for implementation status and [PROMPTS.md](PROMPTS.md) for genuine development notes. Commit hashes will be recorded only after the corresponding commits exist.
