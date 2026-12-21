import { build } from 'esbuild';
import { cp, mkdir, readFile, writeFile } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { frameModule } from './fish.mjs';

const dest = resolve(process.argv[2] ?? '../dist/plugins');
for (const host of ['claude-code', 'antigravity']) {
  const path = join(dest, host);
  await mkdir(path, {recursive: true});
  await cp(host, path, {recursive: true});
  await cp('../LICENSE', join(path, 'LICENSE'));
  await build({entryPoints: ['adapter.mjs'], outfile: join(path, 'adapter.mjs'),
    bundle: true, platform: 'node', format: 'esm', target: 'node22', legalComments: 'eof'});
}
const view = await build({entryPoints: ['aquarium.mjs'], bundle: true, platform: 'browser',
  format: 'iife', target: 'es2022', write: false, legalComments: 'eof'});
const html = await readFile('aquarium.html', 'utf8');
const bundled = view.outputFiles[0].text.replaceAll(/<\/script/gi, '<\\/script');
await writeFile(join(dest, 'antigravity', 'aquarium.html'), html.replace('/* BUNDLED_APP */', () => bundled));
await writeFile(join(dest, 'claude-code', 'hooks', 'fish.js'), frameModule());
