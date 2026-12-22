import { closeSync, lstatSync, openSync, readdirSync, readFileSync, readSync, realpathSync, statSync } from 'node:fs';
import { basename, dirname, extname, join, relative, sep } from 'node:path';

const MAX_BYTES = 3 * 1024 * 1024;
const MAX_FILES = 5000;
const CONFIG = /(?:^|\/)(?:hooks\/[^/]+|hooks|\.mcp|mcp|plugin|marketplace|settings|settings\.local|monitors|\.lsp|package|claude_desktop_config)\.json$/;
const INSTRUCTIONS = /(?:^|\/)(?:SKILL|CLAUDE|CLAUDE\.local|AGENTS|AGENTS\.override|GEMINI|copilot-instructions)\.md$|(?:^|\/)(?:skills|commands|agents|rules|output-styles|prompts)\/.*\.(?:md|mdc|txt)$|\.mdc$|\.instructions\.md$|(?:^|\/)\.(?:cursorrules|windsurfrules|clinerules)$/i;
const DOCS = /(?:^|\/)(?:README|CHANGELOG|CONTRIBUTING|LICENSE|NOTICE|SECURITY|CODE_OF_CONDUCT|HISTORY)[^/]*$|(?:^|\/)docs?\/|\.(?:md|rst|adoc)$/i;
const TESTS = /(?:^|\/)(?:tests?|__tests__|specs?|fixtures?|examples?|evals?|\.github)\/|\.(?:test|spec)\.\w+$|_test\.(?:go|py)$/i;
const DATA = /(?:^|\/)(?:package-lock\.json|yarn\.lock|pnpm-lock\.yaml|poetry\.lock|uv\.lock|Cargo\.lock|go\.sum|bun\.lock)$|\.(?:map|svg|csv|tsv|po)$/i;
const MEDIA = new Set(['.png', '.jpg', '.jpeg', '.gif', '.webp', '.ico', '.bmp', '.woff', '.woff2', '.ttf', '.otf', '.mp3', '.mp4', '.wav', '.ogg', '.webm', '.pdf', '.avif']);

/** What a file is for, because the same line means different things in a hook script and in a README. */
export function classify(path, skillFolder = false) {
  if (DATA.test(path)) return 'data';
  if (CONFIG.test(path) && !TESTS.test(path)) return 'config';
  if (TESTS.test(path)) return 'test';
  if (/^(?:README|CHANGELOG|CONTRIBUTING|LICENSE|SECURITY)\b/i.test(basename(path))) return 'docs';
  if (INSTRUCTIONS.test(path) || (skillFolder && /\.md$/i.test(path))) return 'instructions';
  return DOCS.test(path) ? 'docs' : 'code';
}

function sample(path, size) {
  const fd = openSync(path, 'r');
  try {
    const buffer = Buffer.alloc(Math.min(size, 8000));
    readSync(fd, buffer, 0, buffer.length, 0);
    return buffer;
  } finally { closeSync(fd); }
}

function decode(path) {
  const bytes = readFileSync(path);
  if (bytes[0] === 0xff && bytes[1] === 0xfe) return bytes.toString('utf16le').slice(1);
  return bytes.toString('utf8').replace(/^\uFEFF/, '');
}

/** Lists a folder without following links out of it. Opens files for reading only. */
export function readTarget(target) {
  const single = statSync(target).isFile();
  const root = realpathSync(single ? dirname(target) : target);
  const result = { root, files: [], binaries: [], outsideLinks: [], packages: 0, unread: [] };
  const names = [];
  const seen = new Set();

  const visit = (dir) => {
    const real = realpathSync(dir);
    if (seen.has(real)) return;
    seen.add(real);
    for (const entry of readdirSync(dir).sort()) {
      const path = join(dir, entry);
      let info = lstatSync(path);
      if (info.isSymbolicLink()) {
        let destination;
        try { destination = realpathSync(path); } catch { continue; }
        if (destination !== root && !destination.startsWith(root + sep)) { result.outsideLinks.push(rel(path)); continue; }
        info = statSync(path);
      }
      if (info.isDirectory()) {
        if (entry === '.git') continue;
        if (entry === 'node_modules') { result.packages += countPackages(path); continue; }
        visit(path);
      } else if (info.isFile()) names.push([path, info.size]);
    }
  };
  const rel = (path) => relative(root, path).split(sep).join('/');
  if (single) names.push([join(root, basename(target)), statSync(target).size]);
  else visit(root);

  const skillFolder = names.some(([path]) => rel(path) === 'SKILL.md');
  for (const [path, size] of names) {
    const name = rel(path);
    if (MEDIA.has(extname(name).toLowerCase())) continue;
    const head = size ? sample(path, size) : Buffer.alloc(0);
    const utf16 = head[0] === 0xff && head[1] === 0xfe;
    if (!utf16 && head.includes(0)) { result.binaries.push(name); continue; }
    if (size > MAX_BYTES || result.files.length >= MAX_FILES) { result.unread.push(name); continue; }
    result.files.push({ path: name, kind: single ? classifySingle(name) : classify(name, skillFolder), text: decode(path) });
  }
  return result;
}

// Somebody who names one file means it to be used, not to be documentation.
const classifySingle = (name) => (/\.json$/i.test(name) ? 'config' : /\.(?:md|mdc|txt)$/i.test(name) ? 'instructions' : 'code');

function countPackages(dir) {
  return readdirSync(dir).filter((name) => !name.startsWith('.')).reduce((n, name) => (
    n + (name.startsWith('@') && lstatSync(join(dir, name)).isDirectory() ? readdirSync(join(dir, name)).length : 1)), 0);
}
