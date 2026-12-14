import { copyFileSync, mkdirSync, readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = dirname(fileURLToPath(import.meta.url));
const root = resolve(__dirname, '..');
const outDir = resolve(root, 'dist', 'public');
const jsDir = resolve(outDir, 'js');
const buildTag = String(Date.now());

mkdirSync(outDir, { recursive: true });
copyFileSync(resolve(root, 'src', 'client', 'styles.css'), resolve(outDir, 'styles.css'));
copyFileSync(resolve(root, 'src', 'client', 'favicon.svg'), resolve(outDir, 'favicon.svg'));

// Injeta tag de build em index.html para evitar cache antigo de CSS/JS
let html = readFileSync(resolve(root, 'src', 'client', 'index.html'), 'utf8');
html = html
  .replace(/\/styles\.css(?:\?v=[^"']*)?/g, `/styles.css?v=${buildTag}`)
  .replace(/\/js\/client\/main\.js(?:\?v=[^"']*)?/g, `/js/client/main.js?v=${buildTag}`);
writeFileSync(resolve(outDir, 'index.html'), html, 'utf8');

// Injeta tag de build em todos os imports relativos ES Module dentro de dist/public/js
function stampJsImports(dir) {
  for (const entry of readdirSync(dir)) {
    const full = join(dir, entry);
    const st = statSync(full);
    if (st.isDirectory()) {
      stampJsImports(full);
    } else if (full.endsWith('.js')) {
      const src = readFileSync(full, 'utf8');
      const updated = src.replace(
        /(from\s+['"])(\.\.?\/[^'"]+?\.js)(?:\?v=[^'"]*)?(['"])/g,
        `$1$2?v=${buildTag}$3`,
      );
      if (updated !== src) {
        writeFileSync(full, updated, 'utf8');
      }
    }
  }
}

stampJsImports(jsDir);
console.log(`Assets estaticos copiados e versionados (v=${buildTag}) em dist/public.`);
