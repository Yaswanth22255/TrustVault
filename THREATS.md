# TrustVault threat review

This is a code-based implementation inventory. It is not a penetration test. `npm run check` and the audit primitive unit tests are the only checks currently run; PostgreSQL-backed authorization and adversarial API tests remain pending. The safeguards below must not be treated as independently verified until those tests exist and pass.

| ID | Attack scenario / guarantee | Implemented defense and location | Verification status |
|---|---|---|---|
| T01 IDOR / BOLA (G1) | Change a document UUID in a request | `access()` checks owner or a current recipient share; document metadata is denied with a non-disclosing 404. `server/src/index.ts` | Not yet integration-tested |
| T02 Direct API access (G1) | Skip the UI and call content routes | All document routes use `signedIn`; file routes call `access()` before storage reads. | Not yet integration-tested |
| T03 Permission escalation (G3) | View-only recipient calls download or changes the share | Download checks `DOWNLOAD`; share mutations require the document owner. | Not yet integration-tested |
| T04 Revoked link reuse (G2) | Reuse a document ID after revoke | No share token or storage URL is issued; each new request reads the current share row. | Not yet integration-tested |
| T05 Long-lived URL misuse (G2) | Reuse a copied object URL | Private local storage is not exposed; API proxies bytes. No signed URLs. | Configuration review pending |
| T06 Session theft/fixation | Reuse an old ID or read a browser cookie | Regenerate session on register/login; HttpOnly cookie and production Secure flag. | Review and integration tests pending |
| T07 CSRF | Submit a cross-site state-changing request | SameSite=Lax cookie plus exact Origin and session-bound CSRF token on API mutations. | Browser integration test pending |
| T08 Brute force | Repeated login guesses | Express rate limit on register/login (in-memory limiter). Multi-instance limit coordination is not implemented. | Load and deployment test pending |
| T09 SQL injection | Inject SQL through request fields | Prisma parameterized queries; Zod validation on mutation inputs. | Static review only |
| T10 XSS | Upload active content or inject filenames | Upload signature allowlist for PDF/PNG/JPEG, escaped React text, safe filename header; `nosniff`. | Malicious file/browser tests pending |
| T11 Malicious uploads | Upload executable/polyglot or oversized content | 10 MiB multer cap and detected magic MIME allowlist. No malware scanning or PDF sanitization yet. | Tests pending; residual risk |
| T12 Path traversal | Supply `../` as filename or key | Storage keys are random UUIDs, independent of sanitized display filename. | Unit/integration test pending |
| T13 Audit modification (G5) | Change/delete audit rows through API or SQL | No mutation route; migration trigger rejects update/delete. DB owner can still alter schema/disable trigger; separate restricted production DB roles are not configured. | Trigger test pending |
| T14 Concurrent audit writes (G5) | Two events race on chain head | Transaction-scoped PostgreSQL advisory lock serializes head read/write; business mutation and audit event share a transaction. | Concurrent database test pending |
| T15 Unauthorized deletion (G4) | Recipient deletes another owner's file | Soft delete filters by actual owner ID from session; recipient ID is never accepted from client. | API test pending |
| T16 Information leakage (G1) | Probe private document IDs | Document access returns a consistent 404; metadata is withheld until authorization. | API test pending |
| T17 Insecure admin access | Ordinary user calls admin endpoints | Admin routes and global-chain verification check server-loaded role. No self-service role assignment endpoint exists. | Role abuse test pending |
| T18 Cache leakage (G2) | Shared browser cache exposes prior bytes | Content responses set `private, no-store` and `Pragma: no-cache`. | Header test pending |
| T19 Credential exposure | Secret appears in source or public object bucket | Environment configuration is used; `.env` is ignored; there is no public bucket in the local-storage implementation. Production secret/storage setup is not done. | Deployment review pending |
| T20 Revocation vs in-flight bytes (G2) | Revoke while response is streaming | New requests re-check current state; full file is read after check. Already delivered or an already-authorized in-flight response cannot be recalled. Range streaming is not implemented. | Concurrency test and documented limitation |

## Verification checklist

- `server/src/audit.test.ts`: canonical hash stability and hash chaining inputs (automated unit tests).
- Required next: PostgreSQL integration tests with Alice, Bob, and Charlie for G1–G5, including direct API requests, view/download separation, revocation, owner-only writes, DB trigger rejection, concurrent chain writes, and failed audit writes.
- No production deployment or production security verification has been performed.