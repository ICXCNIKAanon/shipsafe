import { createHash, timingSafeEqual } from 'node:crypto';
import type { Context, Next } from 'hono';

/** Only trusted server configuration grants access; public project IDs never do. */
function configuredTokenHashes(): Record<string, string[]> | null {
  const raw = process.env.SHIPSAFE_PROJECT_TOKEN_HASHES;
  if (!raw || raw.length > 100_000) return null;
  try {
    const parsed: unknown = JSON.parse(raw);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return null;
    const entries = Object.entries(parsed);
    if (entries.length === 0 || entries.length > 1_000) return null;
    const result: Record<string, string[]> = Object.create(null);
    for (const [project, hashes] of entries) {
      if (!project || project.length > 256 || !Array.isArray(hashes) || hashes.length === 0 || hashes.length > 5 ||
          !hashes.every((hash: unknown) => typeof hash === 'string' && /^[a-f0-9]{64}$/.test(hash))) return null;
      result[project] = hashes;
    }
    return result;
  } catch {
    return null;
  }
}

export async function projectAccess(c: Context, next: Next): Promise<Response | void> {
  c.header('Cache-Control', 'private, no-store');
  c.header('Vary', 'Authorization', { append: true });
  const hashes = configuredTokenHashes();
  if (!hashes) {
    return c.json({ error: 'Monitoring access is not configured. Contact the deployment operator.' }, 503);
  }

  const header = c.req.header('Authorization') ?? '';
  const token = header.length <= 1_024 ? /^Bearer ([^\s,]+)$/i.exec(header)?.[1] : undefined;
  if (!token) {
    c.header('WWW-Authenticate', 'Bearer realm="ShipSafe monitoring"');
    return c.json({ error: 'A project access token is required.' }, 401);
  }

  let projectId = c.req.param('projectId');
  if (!projectId) {
    // Hono caches this parse so the upload handler can safely read the same body.
    let body: unknown;
    try { body = await c.req.json(); }
    catch { return c.json({ error: 'Invalid JSON body' }, 400); }
    if (!body || typeof body !== 'object' || !('project_id' in body) || typeof body.project_id !== 'string' || !body.project_id) {
      return c.json({ error: 'A project_id is required.' }, 400);
    }
    projectId = body.project_id;
  }

  const actual = createHash('sha256').update(token).digest();
  const expected = Object.hasOwn(hashes, projectId) ? hashes[projectId] : [];
  // Hashes are fixed-width before constant-time comparison. Do not log tokens.
  const authorized = expected.some((hash) => timingSafeEqual(actual, Buffer.from(hash, 'hex')));
  if (!authorized) return c.json({ error: 'The access token is not authorized for this project.' }, 403);
  await next();
}
