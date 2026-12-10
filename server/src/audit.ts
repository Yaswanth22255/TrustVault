import { createHash } from 'node:crypto';
import type { Prisma, PrismaClient, AuditAction } from '@prisma/client';

type Db = Prisma.TransactionClient | PrismaClient;
const ZERO = '0'.repeat(64);
export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`;
  const record = value as Record<string, unknown>;
  return `{${Object.keys(record).sort().map(key => `${JSON.stringify(key)}:${canonicalJson(record[key])}`).join(',')}}`;
}
export function hashAuditEvent(event: { actorId: string | null; action: string; documentId: string | null; targetUserId: string | null; timestamp: string; metadata: unknown; previousHash: string }) {
  return createHash('sha256').update(canonicalJson(event)).digest('hex');
}
export async function appendAudit(db: Db, event: { actorId?: string; action: AuditAction; documentId?: string; targetUserId?: string; metadata?: Record<string, unknown> }) {
  // Serialize head selection and insertion for the lifetime of the surrounding transaction.
  await db.$queryRaw`SELECT 1 AS locked FROM (SELECT pg_advisory_xact_lock(174901, 1)) AS lock_guard`;
  const prior = await db.auditLog.findFirst({ orderBy: { sequenceNumber: 'desc' }, select: { currentHash: true } });
  const previousHash = prior?.currentHash ?? ZERO;
  const timestamp = new Date();
  const currentHash = hashAuditEvent({ actorId: event.actorId ?? null, action: event.action, documentId: event.documentId ?? null, targetUserId: event.targetUserId ?? null, timestamp: timestamp.toISOString(), metadata: event.metadata ?? {}, previousHash });
  return db.auditLog.create({ data: { ...event, timestamp, metadata: (event.metadata ?? {}) as Prisma.InputJsonValue, previousHash, currentHash } });
}