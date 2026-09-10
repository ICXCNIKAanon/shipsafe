import { describe, it, expect } from 'vitest';
import { mkdtemp, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { runGraphEngine } from '../../../src/engines/graph/index.js';

describe('Graph scan scope and entry point context', () => {
  it('retains affected callers when a sink changes, excludes unrelated findings, and distinguishes CLI handlers', async () => {
    const root = await mkdtemp(join(tmpdir(), 'shipsafe-scope-'));
    try {
      await writeFile(join(root,'handler.ts'), 'import {executeRaw} from "./database";\nexport async function handleRequest(req:any) { return executeRaw(req.body.sql); }');
      await writeFile(join(root,'database.ts'), 'export function executeRaw(sql:string) { return sql; }');
      await writeFile(join(root,'cli.ts'), 'export async function handleCliAction(options:unknown) { return options; }');
      const full = await runGraphEngine({targetPath:root, scope:'all'});
      expect(full.findings.some(f => f.description.includes('handleRequest'))).toBe(true);
      expect(full.findings.some(f => f.description.includes('handleCliAction'))).toBe(false);
      const unrelated = await runGraphEngine({targetPath:root, scope:'staged', stagedFiles:['cli.ts']});
      expect(unrelated.findings).toEqual([]);
      const changedSink = await runGraphEngine({targetPath:root, scope:'staged', stagedFiles:['database.ts']});
      expect(changedSink.findings.some(f => f.description.includes('handleRequest'))).toBe(true);
      const fileScope = await runGraphEngine({targetPath:root, scope:'file:cli.ts'});
      expect(fileScope.findings).toEqual([]);
    } finally { await rm(root,{recursive:true,force:true}); }
  });
});
