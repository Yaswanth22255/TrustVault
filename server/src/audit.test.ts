import { describe, expect, it } from 'vitest';
import { canonicalJson, hashAuditEvent } from './audit.js';

describe('audit hash primitives', () => {
  it('canonicalizes nested object keys so storage ordering cannot change a digest', () => {
    expect(canonicalJson({ z: 1, a: { y: true, b: [3, { z: 'x', a: null }] } }))
      .toBe(canonicalJson({ a: { b: [3, { a: null, z: 'x' }], y: true }, z: 1 }));
  });

  it('binds the event fields and prior hash into SHA-256', () => {
    const event = { actorId: 'u1', action: 'VIEW', documentId: 'd1', targetUserId: null, timestamp: '2026-12-10T00:00:00.000Z', metadata: {}, previousHash: '0'.repeat(64) };
    const digest = hashAuditEvent(event);
    expect(digest).toMatch(/^[a-f0-9]{64}$/);
    expect(hashAuditEvent({ ...event, previousHash: '1'.repeat(64) })).not.toBe(digest);
    expect(hashAuditEvent({ ...event, action: 'DOWNLOAD' })).not.toBe(digest);
  });
});