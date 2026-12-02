import { readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { build } from 'esbuild';

const __dirname = dirname(fileURLToPath(import.meta.url));
const outDir = resolve(__dirname, 'dist');
mkdirSync(outDir, { recursive: true });

const result = await build({
  entryPoints: [resolve(__dirname, 'src/app.ts')],
  bundle: true,
  minify: true,
  write: false,
  platform: 'browser',
  format: 'iife',
  target: ['es2022'],
  define: {
    'process.env.NODE_ENV': '"production"',
  },
});

const jsBundle = result.outputFiles[0].text;
const css = readFileSync(resolve(__dirname, 'styles.css'), 'utf8');
const htmlTemplate = readFileSync(resolve(__dirname, 'index.html'), 'utf8');

// Use callback replacers so `$` sequences (e.g. `$$` currency literals) inside
// minified JS/CSS are never interpreted as String.prototype.replace patterns.
const finalHtml = htmlTemplate
  .replace('<!-- INLINE_STYLES -->', () => `<style>\n${css}\n</style>`)
  .replace('<!-- INLINE_SCRIPT -->', () => `<script>\n${jsBundle}\n</script>`);

const outPath = resolve(outDir, 'index.html');
writeFileSync(outPath, finalHtml, 'utf8');
console.log(
  `Built self-contained BAS3D LABS Clear UI -> ${outPath} (${(Buffer.byteLength(finalHtml) / 1024).toFixed(1)} KB)`
);
