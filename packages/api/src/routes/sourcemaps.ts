import { Hono } from 'hono';
import { bodyLimit } from 'hono/body-limit';
import { projectAccess } from '../middleware/project-access.js';
import {
  dbStoreSourceMap,
} from '../db/sourcemap-repo.js';

const MAX_BATCH_SIZE = 100;
const MAX_SOURCE_MAP_BYTES = 10 * 1024 * 1024; // 10 MB

function isValidFilePath(p: string): boolean {
  if (!p || typeof p !== 'string') return false;
  if (p.includes('\0')) return false;
  if (p.includes('..')) return false;
  if (p.startsWith('/')) return false;
  return true;
}

export const sourcemapRoutes = new Hono();

sourcemapRoutes.post('/sourcemaps', bodyLimit({ maxSize: 11 * 1024 * 1024 }), projectAccess, async (c) => {
  let body: {
    project_id?: string;
    release?: string;
    file_path?: string;
    source_map?: string;
  };

  try {
    body = await c.req.json();
  } catch {
    return c.json({ error: 'Invalid JSON body' }, 400);
  }

  if (!body || typeof body.project_id !== 'string' || !body.project_id ||
      typeof body.release !== 'string' || !body.release ||
      typeof body.file_path !== 'string' || !body.file_path ||
      typeof body.source_map !== 'string' || !body.source_map) {
    return c.json({ error: 'Missing required fields: project_id, release, file_path, source_map' }, 400);
  }

  if (!isValidFilePath(body.file_path)) {
    return c.json({ error: 'Invalid file_path. Must be relative and contain no traversal sequences.' }, 400);
  }

  if (Buffer.byteLength(body.source_map, 'utf8') > MAX_SOURCE_MAP_BYTES) {
    return c.json({ error: `Source map exceeds maximum size of ${MAX_SOURCE_MAP_BYTES} bytes.` }, 400);
  }

  dbStoreSourceMap(body.project_id, body.release, body.file_path, body.source_map);

  return c.json(
    {
      stored: true,
      file_path: body.file_path,
      release: body.release,
    },
    201,
  );
});

sourcemapRoutes.post('/sourcemaps/batch', bodyLimit({ maxSize: 11 * 1024 * 1024 }), projectAccess, async (c) => {
  let body: {
    project_id?: string;
    release?: string;
    source_maps?: Array<{ file_path: string; source_map: string }>;
  };

  try {
    body = await c.req.json();
  } catch {
    return c.json({ error: 'Invalid JSON body' }, 400);
  }

  if (!body || typeof body.project_id !== 'string' || !body.project_id ||
      typeof body.release !== 'string' || !body.release || !body.source_maps) {
    return c.json({ error: 'Missing required fields: project_id, release, source_maps' }, 400);
  }

  if (!Array.isArray(body.source_maps)) {
    return c.json({ error: 'source_maps must be an array.' }, 400);
  }

  if (body.source_maps.length > MAX_BATCH_SIZE) {
    return c.json({ error: `Batch exceeds maximum of ${MAX_BATCH_SIZE} source maps.` }, 400);
  }

  for (const entry of body.source_maps) {
    if (!entry || typeof entry !== 'object' || typeof entry.source_map !== 'string' || !entry.source_map) {
      return c.json({ error: 'Each source map must contain a file_path and source_map string.' }, 400);
    }
    if (!isValidFilePath(entry.file_path)) {
      return c.json({ error: `Invalid file_path: "${entry.file_path}". Must be relative and contain no traversal sequences.` }, 400);
    }
    if (Buffer.byteLength(entry.source_map, 'utf8') > MAX_SOURCE_MAP_BYTES) {
      return c.json({ error: `Source map "${entry.file_path}" exceeds maximum size.` }, 400);
    }
  }

  // Validate the entire batch before changing stored maps.
  for (const entry of body.source_maps) {
    dbStoreSourceMap(body.project_id, body.release, entry.file_path, entry.source_map);
  }

  return c.json(
    {
      stored: body.source_maps.length,
      release: body.release,
    },
    201,
  );
});
