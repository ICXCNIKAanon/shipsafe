import { createHash } from 'node:crypto';
import { beforeEach, afterEach, describe, expect, it, vi } from 'vitest';
import app from '../../src/index.js';
import { createDatabase, closeDatabase } from '../../src/db/database.js';
import { dbStoreError, dbGetErrors } from '../../src/db/error-repo.js';
import { dbGetSourceMap } from '../../src/db/sourcemap-repo.js';

const tokenA = 'test-only-project-a-access-token';
const tokenB = 'test-only-project-b-access-token';
const hash = (token: string) => createHash('sha256').update(token).digest('hex');
const headers = (token = tokenA) => ({ Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' });

beforeEach(() => {
  createDatabase(':memory:');
  vi.stubEnv('SHIPSAFE_PROJECT_TOKEN_HASHES', JSON.stringify({ a: [hash(tokenA)], b: [hash(tokenB)] }));
});
afterEach(() => { closeDatabase(); vi.unstubAllEnvs(); });

describe('project-scoped monitoring authorization', () => {
  it.each([
    ['/v1/errors/a', 'GET'], ['/v1/errors/a/error/status', 'GET'],
    ['/v1/errors/a/error/resolve', 'POST'], ['/v1/performance/a', 'GET'],
    ['/v1/api-errors/a', 'GET'], ['/v1/sourcemaps', 'POST'], ['/v1/sourcemaps/batch', 'POST'],
  ])('requires credentials on %s', async (path, method) => {
    const response = await app.request(path, { method, headers: { 'X-Project-ID': 'a' } });
    expect(response.status).toBe(401);
    expect(response.headers.get('cache-control')).toContain('no-store');
  });

  it.each(['', 'not-json', '{}', '{"a":["bad-hash"]}', '{"a":[]}'])('fails closed for missing or invalid credential configuration %j', async (config) => {
    vi.stubEnv('SHIPSAFE_PROJECT_TOKEN_HASHES', config);
    const response = await app.request('/v1/errors/a', { headers: headers() });
    expect(response.status).toBe(503);
  });

  it('allows the registered project token and prevents response caching', async () => {
    const response = await app.request('/v1/errors/a', { headers: headers() });
    expect(response.status).toBe(200);
    expect(response.headers.get('cache-control')).toBe('private, no-store');
    expect(response.headers.get('vary')).toContain('Authorization');
  });

  it('rejects a valid token belonging to another project and a format-only license', async () => {
    for (const token of [tokenA, 'SS-PRO-unregistered0000']) {
      const response = await app.request('/v1/errors/b', { headers: headers(token) });
      expect(response.status).toBe(403);
    }
  });

  it('supports token rotation and ignores public project IDs in query/header', async () => {
    vi.stubEnv('SHIPSAFE_PROJECT_TOKEN_HASHES', JSON.stringify({ a: [hash(tokenA), hash(tokenB)] }));
    expect((await app.request('/v1/errors/a', { headers: headers(tokenB) })).status).toBe(200);
    expect((await app.request('/v1/errors/b?project_id=a', { headers: { ...headers(), 'X-Project-ID': 'a' } })).status).toBe(403);
  });

  it('cannot resolve an error from another project even with a valid token for the URL project', async () => {
    dbStoreError({ id: 'error-b', project_id: 'b', severity: 'high', title: 'Private fixture', file: 'app.ts', line: 1,
      root_cause: '', suggested_fix: '', users_affected: 1, occurrences: 1, first_seen: new Date().toISOString(),
      last_seen: new Date().toISOString(), status: 'open', stack_trace: '' });
    const response = await app.request('/v1/errors/a/error-b/resolve', { method: 'POST', headers: headers() });
    expect(response.status).toBe(404);
    expect(dbGetErrors('b')[0].status).toBe('open');
    expect((await app.request('/v1/errors/b/error-b/resolve', { method: 'POST', headers: headers(tokenB) })).status).toBe(200);
    expect(dbGetErrors('b', { status: 'resolved' })).toHaveLength(1);
  });

  it('authorizes source maps against the body project and never stores a rejected upload', async () => {
    const body = JSON.stringify({ project_id: 'b', release: '1', file_path: 'app.js', source_map: '{}' });
    const denied = await app.request('/v1/sourcemaps', { method: 'POST', headers: { ...headers(), 'X-Project-ID': 'a' }, body });
    expect(denied.status).toBe(403);
    expect(dbGetSourceMap('b', '1', 'app.js')).toBeUndefined();
    expect((await app.request('/v1/sourcemaps', { method: 'POST', headers: headers(tokenB), body })).status).toBe(201);
  });


  it('rejects malformed or partially invalid source-map batches without partial writes', async () => {
    for (const source_maps of [[null], [{ file_path: 'first.js', source_map: '{}' }, { file_path: '../bad.js', source_map: '{}' }]]) {
      const body = JSON.stringify({ project_id: 'a', release: '1', source_maps });
      const response = await app.request('/v1/sourcemaps/batch', { method: 'POST', headers: headers(), body });
      expect(response.status).toBe(400);
      expect(dbGetSourceMap('a', '1', 'first.js')).toBeUndefined();
    }
    const invalidRelease = JSON.stringify({ project_id: 'a', release: {}, file_path: 'app.js', source_map: '{}' });
    expect((await app.request('/v1/sourcemaps', { method: 'POST', headers: headers(), body: invalidRelease })).status).toBe(400);
  });

  it('rejects oversized uploads before parsing or database writes', async () => {
    const response = await app.request('/v1/sourcemaps', { method: 'POST', headers: { ...headers(), 'Content-Length': String(12 * 1024 * 1024) }, body: '{}' });
    expect(response.status).toBe(413);
  });

  it('keeps public health, browser preflight and event ingestion available without a read token', async () => {
    vi.stubEnv('SHIPSAFE_PROJECT_TOKEN_HASHES', '');
    expect((await app.request('/health')).status).toBe(200);
    expect((await app.request('/v1/errors/a', { method: 'OPTIONS', headers: { Origin: 'https://shipsafe.org', 'Access-Control-Request-Method': 'GET' } })).status).toBe(204);
    const response = await app.request('/v1/events', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ project_id: 'a', events: [] }) });
    expect(response.status).toBe(202);
  });
});
