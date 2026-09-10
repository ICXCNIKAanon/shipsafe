import { readdir, unlink } from 'node:fs/promises';
import { join } from 'node:path';

/** Remove links from a disposable checkout before any scanner reads it.
 * Repository-authored links must not redirect analysis into the auditor's machine. */
export async function prepareAuditCheckout(root: string): Promise<void> {
  let entriesSeen = 0;
  async function walk(dir: string, depth: number): Promise<void> {
    if (depth > 50) throw new Error('Repository exceeds the audit directory depth limit. No grade was produced.');
    const entries = await readdir(dir, { withFileTypes: true });
    for (const entry of entries) {
      if (++entriesSeen > 50_000) throw new Error('Repository exceeds the audit file limit. No grade was produced.');
      const path = join(dir, entry.name);
      if (entry.isSymbolicLink()) {
        await unlink(path);
      } else if (entry.name !== '.git' && entry.isDirectory()) {
        await walk(path, depth + 1);
      }
    }
  }
  await walk(root, 0);
  // A repository being evaluated must not select which evidence its own audit ignores.
  for (const name of ['.shipsafeignore', '.gitignore']) {
    await unlink(join(root, name)).catch((error: NodeJS.ErrnoException) => {
      if (error.code !== 'ENOENT') throw error;
    });
  }
}
