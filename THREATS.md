# TrustVault threat review

This is a code-based implementation inventory, not a penetration test. Unit tests and PostgreSQL-backed authorization/audit integration tests are present. The integration tests are conditional on `TEST_DATABASE_URL`; GitHub Actions provisions an ephemeral PostgreSQL service and runs them. The CI suite passed on GitHub Actions run #8, which migrated PostgreSQL, passed all five tests (two unit and three integration cases), built both apps, and passed the dependency audit. This is automated regression evidence, not a penetration test.

| ID | Attack scenario / guarantee | Implemented defense and location | Verification status |
|---|---|---|---|
| T01 IDOR / BOLA (G1) | Change a document UUID in a request | `access()` checks owner or a current recipient share; document metadata is denied with a non-disclosing 404. `server/src/index.ts` | CI run #8 passed |
| T02 Direct API access (G1) | Skip the UI and call content routes | All document routes use `signedIn`; file routes call `access()` before storage reads. | CI run #8 passed |
| T03 Permission escalation (G3) | View-only recipient calls download or changes the share | Download checks `DOWNLOAD`; share mutations require the document owner. | CI run #8 passed |
| T04 Revoked link reuse (G2) | Reuse a document ID after revoke | No share token or storage URL is issued; each new request reads the current share row. | CI run #8 passed |
| T05 Long-lived URL misuse (G2) | Reuse a copied object URL | Private local storage is not exposed; API proxies bytes. No signed URLs. | Configuration review pending |
| T06 Session theft/fixation | Reuse an old ID or read a browser cookie | Regenerate session on register/login; HttpOnly cookie, Secure in production, and SameSite=None for cross-origin HTTPS deployment. | Review pending; CI exercises registration and login |
| T07 CSRF | Submit a cross-site state-changing request | Exact Origin and session-bound CSRF token on API mutations; SameSite=Lax in development and Secure/SameSite=None in production. | API CSRF test passed in CI #8; browser test pending |
| T08 Brute force | Repeated login guesses | Express rate limit on register/login (in-memory limiter). Multi-instance limit coordination is not implemented. | Load and deployment test pending |
| T09 SQL injection | Inject SQL through request fields | Prisma parameterized queries; Zod validation on mutation inputs. | Static review only |
| T10 XSS | Upload active content or inject filenames | Upload signature allowlist for PDF/PNG/JPEG, escaped React text, safe filename header; `nosniff`. | Malicious file/browser tests pending |
| T11 Malicious uploads | Upload executable/polyglot or oversized content | 10 MiB multer cap and detected magic MIME allowlist. No malware scanning or PDF sanitization yet. | Tests pending; residual risk |
| T12 Path traversal | Supply `../` as filename or key | Storage keys are random UUIDs, independent of sanitized display filename. | Unit/integration test pending |
| T13 Audit modification (G5) | Change/delete audit rows through API or SQL | No mutation route; migration trigger rejects update/delete. DB owner can still alter schema/disable trigger; separate restricted production DB roles are not configured. | CI run #8 passed |
| T14 Concurrent audit writes (G5) | Two events race on chain head | Transaction-scoped PostgreSQL advisory lock serializes head read/write; business mutation and audit event share a transaction. | Concurrent audit integration test passed in CI #8 |
| T15 Unauthorized deletion (G4) | Recipient deletes another owner's file | Soft delete filters by actual owner ID from session; recipient ID is never accepted from client. | CI run #8 passed |
| T16 Information leakage (G1) | Probe private document IDs | Document access returns a consistent 404; metadata is withheld until authorization. | CI run #8 passed |
| T17 Insecure admin access | Ordinary user calls admin endpoints | Admin routes and global-chain verification check server-loaded role. No self-service role assignment endpoint exists. | Non-admin audit verification denial passed in CI #8 |
| T18 Cache leakage (G2) | Shared browser cache exposes prior bytes | Content responses set `private, no-store` and `Pragma: no-cache`. | Header test pending |
| T19 Credential exposure | Secret appears in source or public object bucket | Environment configuration is used; `.env` is ignored; there is no public bucket in the local-storage implementation. Production secret/storage setup is not done. | Deployment review pending |
| T20 Revocation vs in-flight bytes (G2) | Revoke while response is streaming | New requests re-check current state; full file is read after check. Already delivered or an already-authorized in-flight response cannot be recalled. Range streaming is not implemented. | CI exercises concurrent audit writes; in-flight response limitation documented |

## Verification checklist

- `server/src/audit.test.ts`: canonical hash stability and hash chaining inputs (automated unit tests).
- PostgreSQL integration suite: Alice, Bob, and Charlie cover direct API access, view/download separation, immediate revocation, owner-only writes, audit trigger rejection, concurrent audit writes, and chain verification. GitHub Actions runs it against an ephemeral PostgreSQL instance; remote result is pending.
- No production deployment or production security verification has been performed.
