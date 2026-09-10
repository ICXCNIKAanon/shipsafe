import { createHash } from 'node:crypto';
import { vi } from 'vitest';
import app from '../../src/index.js';

// Explicit credentials for route-behavior fixtures; security tests use raw app.request.
const testToken = 'shipsafe-test-project-token-not-a-live-credential';
export function configureTestAccess(): void {
  const hash = createHash('sha256').update(testToken).digest('hex');
  vi.stubEnv('SHIPSAFE_PROJECT_TOKEN_HASHES', JSON.stringify(Object.fromEntries(
    ['proj_test', 'proj_unknown', 'proj_abc', 'proj-1'].map((project) => [project, [hash]]),
  )));
}
export function authorizedRequest(input: Parameters<typeof app.request>[0], init?: RequestInit): ReturnType<typeof app.request> {
  const headers = new Headers(init?.headers);
  headers.set('Authorization', `Bearer ${testToken}`);
  return app.request(input, { ...init, headers });
}
