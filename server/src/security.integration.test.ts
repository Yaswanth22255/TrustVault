import 'dotenv/config';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import request from 'supertest';

const testDatabaseUrl = process.env.TEST_DATABASE_URL;
const integration = describe.skipIf(!testDatabaseUrl);
const origin = 'http://localhost:5173';
const png = Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+/g1sAAAAASUVORK5CYII=', 'base64');
type Agent = ReturnType<typeof request.agent>;
type Account = { agent: Agent; csrf: string; email: string; password: string };
let app: any;
let prisma: any;
let pool: any;
let alice: Account;
let bob: Account;
let charlie: Account;
let documentId: string;
let shareId: string;
let admin: Account;

async function register(fullName: string, email: string): Promise<Account> {
  const agent = request.agent(app);
  const password = 'correct horse battery staple 2026';
  const response = await agent.post('/api/v1/auth/register').send({ fullName, email, password }).expect(201);
  return { agent, csrf: response.body.csrfToken, email, password };
}

function mutating(agent: Agent, path: string, account: Account) {
  return agent.post(path).set('Origin', origin).set('x-csrf-token', account.csrf);
}

function deleting(agent: Agent, path: string, account: Account) {
  return agent.delete(path).set('Origin', origin).set('x-csrf-token', account.csrf);
}

integration('TrustVault PostgreSQL security integration', () => {
  beforeAll(async () => {
    if (!testDatabaseUrl) return;
    process.env.DATABASE_URL = testDatabaseUrl;
    process.env.NODE_ENV = 'test';
    process.env.SESSION_SECRET = 'integration-test-session-secret-with-32-bytes';
    process.env.CLIENT_ORIGIN = origin;
    process.env.STORAGE_DIR = './storage-integration-test';
    ({ app, prisma, pool } = await import('./index.js'));
    const stamp = `${Date.now()}-${Math.random().toString(16).slice(2)}`;
    alice = await register('Alice Owner', `alice-${stamp}@example.test`);
    bob = await register('Bob Recipient', `bob-${stamp}@example.test`);
    charlie = await register('Charlie Stranger', `charlie-${stamp}@example.test`);
    const uploaded = await mutating(alice.agent, '/api/v1/documents', alice)
      .attach('file', png, { filename: 'proof.png', contentType: 'image/png' }).expect(201);
    documentId = uploaded.body.id;
  }, 30_000);

  afterAll(async () => {
    if (prisma) await prisma.$disconnect();
    if (pool) await pool.end();
  });

  it('denies unauthenticated, private, and modified-ID direct API access', async () => {
    await request(app).get(`/api/v1/documents/${documentId}`).expect(401);
    const changedId = `${documentId.slice(0, -1)}${documentId.endsWith('a') ? 'b' : 'a'}`;
    for (const id of [documentId, changedId]) {
      await charlie.agent.get(`/api/v1/documents/${id}`).expect(404);
      await charlie.agent.get(`/api/v1/documents/${id}/view`).expect(404);
      await charlie.agent.get(`/api/v1/documents/${id}/download`).expect(404);
    }
    await request(app).get(`/api/v1/documents/${documentId}/download`).expect(401);
  });

  it('enforces view/download permissions and makes revocation effective on the next request', async () => {
    const noCsrf = await alice.agent.post(`/api/v1/documents/${documentId}/shares`)
      .set('Origin', origin).send({ email: bob.email, permission: 'view' }).expect(403);
    expect(noCsrf.body.error).toBe('Request verification failed');

    const granted = await mutating(alice.agent, `/api/v1/documents/${documentId}/shares`, alice)
      .send({ email: bob.email, permission: 'view' }).expect(201);
    shareId = granted.body.id;
    await bob.agent.get(`/api/v1/documents/${documentId}`).expect(200);
    await bob.agent.get(`/api/v1/documents/${documentId}/view`).expect(200);
    await bob.agent.get(`/api/v1/documents/${documentId}/download`).expect(404);

    await mutating(bob.agent, `/api/v1/documents/${documentId}/shares/${shareId}`, bob)
      .send({ permission: 'download' }).expect(404);
    await deleting(bob.agent, `/api/v1/documents/${documentId}/shares/${shareId}`, bob).expect(404);
    await mutating(charlie.agent, `/api/v1/documents/${documentId}/shares`, charlie)
      .send({ email: charlie.email, permission: 'download' }).expect(404);
    await deleting(charlie.agent, `/api/v1/documents/${documentId}`, charlie).expect(404);

    await alice.agent.patch(`/api/v1/documents/${documentId}/shares/${shareId}`)
      .set('Origin', origin).set('x-csrf-token', alice.csrf).send({ permission: 'download' }).expect(200);
    await bob.agent.get(`/api/v1/documents/${documentId}/download`).expect(200);
    await alice.agent.delete(`/api/v1/documents/${documentId}/shares/${shareId}`)
      .set('Origin', origin).set('x-csrf-token', alice.csrf).expect(204);
    await bob.agent.get(`/api/v1/documents/${documentId}`).expect(404);
    await bob.agent.get(`/api/v1/documents/${documentId}/view`).expect(404);
    await bob.agent.get(`/api/v1/documents/${documentId}/download`).expect(404);
    await bob.agent.get(`/api/v1/documents/${documentId}/view`).set('Range', 'bytes=0-3').expect(404);
  });

  it('records one event per successful operation, serializes concurrent audit writes, and rejects row tampering', async () => {
    const aliceLogin = await alice.agent.post('/api/v1/auth/login').send({ email: alice.email, password: alice.password }).expect(200);
    alice.csrf = aliceLogin.body.csrfToken;
    const uploads = await Promise.all(Array.from({ length: 4 }, (_, i) =>
      mutating(alice.agent, '/api/v1/documents', alice)
        .attach('file', png, { filename: `parallel-${i}.png`, contentType: 'image/png' }).expect(201)));
    expect(uploads).toHaveLength(4);

    const counts = await prisma.auditLog.groupBy({ by: ['action'], where: { documentId }, _count: { _all: true } });
    const byAction = Object.fromEntries(counts.map((row: any) => [row.action, row._count._all]));
    expect(byAction.UPLOAD).toBe(1);
    expect(byAction.SHARE).toBe(1);
    expect(byAction.PERMISSION_CHANGE).toBe(1);
    expect(byAction.REVOKE).toBe(1);
    expect(byAction.VIEW).toBe(1);
    expect(byAction.DOWNLOAD).toBe(1);
    expect(await prisma.auditLog.count({ where: { actorId: (await prisma.user.findUnique({ where: { email: alice.email } })).id, action: 'LOGIN' } })).toBe(1);

    admin = await register('Audit Administrator', `admin-${Date.now()}@example.test`);
    const adminId = (await prisma.user.findUnique({ where: { email: admin.email } })).id;
    await prisma.user.update({ where: { id: adminId }, data: { role: 'ADMIN' } });
    const login = await admin.agent.post('/api/v1/auth/login').send({ email: admin.email, password: admin.password }).expect(200);
    admin.csrf = login.body.csrfToken;

    const before = await prisma.auditLog.findFirst({ where: { documentId }, orderBy: { sequenceNumber: 'asc' } });
    await expect(pool.query('UPDATE audit_logs SET metadata = $1 WHERE sequence_number = $2', ['{}', before.sequenceNumber.toString()])).rejects.toThrow(/append-only/i);
    const verification = await admin.agent.get('/api/v1/audit/verify').expect(200);
    expect(verification.body.valid).toBe(true);
    expect(verification.body.checked).toBeGreaterThan(0);
    await alice.agent.get('/api/v1/audit/verify').expect(403);
  });
});
