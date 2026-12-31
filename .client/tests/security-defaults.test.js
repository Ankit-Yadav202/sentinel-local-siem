import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, resolve } from 'node:path';

const here = dirname(fileURLToPath(import.meta.url));
const viteConfig = readFileSync(resolve(here, '../vite.config.js'), 'utf8');

test('Vite dev server binds to loopback and uses a strict port', () => {
  assert.match(viteConfig, /server:\s*\{[\s\S]*?host:\s*['"]127\.0\.0\.1['"]/);
  assert.match(viteConfig, /server:\s*\{[\s\S]*?strictPort:\s*true/);
});

test('Vite preview server binds to loopback and uses a strict port', () => {
  assert.match(viteConfig, /preview:\s*\{[\s\S]*?host:\s*['"]127\.0\.0\.1['"]/);
  assert.match(viteConfig, /preview:\s*\{[\s\S]*?strictPort:\s*true/);
});

test('frontend lockfile contains the patched and compatible Vite dependency set', () => {
  const lock = JSON.parse(readFileSync(resolve(here, '../package-lock.json'), 'utf8'));
  assert.equal(lock.packages[''].devDependencies.vite, '8.3.7');
  assert.equal(lock.packages['node_modules/vite'].version, '8.3.7');
  assert.equal(lock.packages['node_modules/postcss'].version, '8.5.32');
  assert.equal(lock.packages['node_modules/rolldown'].version, '1.2.18');
  assert.equal(lock.packages['node_modules/@oxc-project/types'].version, '0.156.0');
});
