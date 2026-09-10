import type { ShipSafeConfig } from '../types.js';

/** Keep project access tokens in the process environment, out of repository config. */
export function getApiAuthHeaders(config: Pick<ShipSafeConfig, 'licenseKey'>): Record<string, string> {
  const token = process.env.SHIPSAFE_API_TOKEN?.trim() || config.licenseKey?.trim();
  return token ? { Authorization: `Bearer ${token}` } : {};
}

export function monitoringAccessError(status: number): string | undefined {
  if (status === 401 || status === 403) return 'Monitoring access requires a project token. Set SHIPSAFE_API_TOKEN to the token provisioned for this project by the API operator.';
  if (status === 503) return 'Monitoring access is unavailable. Ask the API operator to configure project access credentials.';
  return undefined;
}
