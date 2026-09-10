import { afterEach, describe, expect, it, vi } from 'vitest';
import { getApiAuthHeaders, monitoringAccessError } from '../../src/config/api-auth.js';
afterEach(() => vi.unstubAllEnvs());
describe('monitoring credentials', () => {
  it('prefers an environment project token to a legacy license key', () => {
    vi.stubEnv('SHIPSAFE_API_TOKEN', '  project-token  ');
    expect(getApiAuthHeaders({ licenseKey: 'legacy-issued-key' })).toEqual({ Authorization: 'Bearer project-token' });
  });
  it('preserves existing issued-key clients and omits missing credentials', () => {
    vi.stubEnv('SHIPSAFE_API_TOKEN', '');
    expect(getApiAuthHeaders({ licenseKey: 'legacy-issued-key' })).toEqual({ Authorization: 'Bearer legacy-issued-key' });
    expect(getApiAuthHeaders({})).toEqual({});
  });
  it('explains authentication and configuration errors without credentials', () => {
    expect(monitoringAccessError(403)).toContain('SHIPSAFE_API_TOKEN');
    expect(monitoringAccessError(503)).toContain('operator');
    expect(monitoringAccessError(404)).toBeUndefined();
  });
});
