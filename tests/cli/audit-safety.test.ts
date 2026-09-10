import { describe, it, expect } from 'vitest';
import { mkdtemp, mkdir, writeFile, readFile, symlink, lstat, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { prepareAuditCheckout } from '../../src/cli/audit-safety.js';

describe('Remote audit checkout isolation', () => {
  it('removes outside links, loops, and repository-authored exclusions while preserving regular source', async () => {
    const root = await mkdtemp(join(tmpdir(), 'shipsafe-isolation-'));
    const repo = join(root, 'repo');
    await mkdir(repo);
    try {
      const outside = join(root, 'outside.txt');
      await writeFile(outside, 'private fixture: never scan through the link');
      await writeFile(join(repo, 'index.ts'), 'export const ok = true;');
      await writeFile(join(repo, '.shipsafeignore'), '*');
      await writeFile(join(repo, '.gitignore'), '*');
      await symlink(outside, join(repo, 'CLAUDE.md'));
      await symlink(repo, join(repo, 'loop'));
      await prepareAuditCheckout(repo);
      for (const name of ['CLAUDE.md', 'loop', '.shipsafeignore', '.gitignore']) {
        await expect(lstat(join(repo, name))).rejects.toMatchObject({code:'ENOENT'});
      }
      expect(await readFile(outside,'utf8')).toContain('private fixture');
      expect(await readFile(join(repo,'index.ts'),'utf8')).toBe('export const ok = true;');
    } finally { await rm(root,{recursive:true,force:true}); }
  });
});
