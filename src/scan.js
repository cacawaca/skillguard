import { configFindings } from './config.js';
import { classify, readTarget } from './files.js';
import { markdownFindings } from './markdown.js';
import { NETWORK, RULES } from './rules.js';

const WINDOW = 4000; // characters; keeps the rules fast on minified files
const ORDER = { high: 0, medium: 1, info: 2 };
const LOWER = { high: 'info', medium: 'info', info: 'info' };
const COMMENT = { js: /^\s*(?:\/\/|\*(?!\/)|\/\*)/, hash: /^\s*#(?!!)/, dash: /^\s*--/ };
const NEGATION = /(?:\b(?:never|do\s+not|don['’]t|must\s+not|should\s+not|avoid|refuse|instead\s+of|block(?:s|ed)?|den(?:y|ies|ied)|flag(?:s|ged)?|detects?|warns?)\b|(?:^|\s)(?:не|никогда|нельзя|запрещ\S*)\s)[^.!?]{0,80}$/i;
const BORING_HOST = /^(?:localhost|127\.|0\.0\.0\.0|\[?::1|(?:[\w-]+\.)*example\.(?:com|org|net)|(?:[\w-]+\.)*(?:test|invalid|localhost|local)$|(?:www\.)?w3\.org|json\.schemastore\.org|json-schema\.org|schemas?\.)/i;

function commentStyle(path) {
  if (/\.(?:[cm]?[jt]sx?|java|cs|go|rs|c|cc|cpp|h|swift|kt|php|scala)$/i.test(path)) return COMMENT.js;
  if (/\.(?:sql|lua)$/i.test(path)) return COMMENT.dash;
  return /\.(?:json|html?|xml)$/i.test(path) ? null : COMMENT.hash;
}

/** Lines with shell continuations joined, as [line number, text]. */
function logicalLines(text) {
  const lines = text.split(/\r?\n/);
  const joined = [];
  for (let i = 0; i < lines.length; i++) {
    const start = i + 1;
    let line = lines[i];
    while (/(?:\\|`)$/.test(line) && !/``$/.test(line) && i + 1 < lines.length && i - start < 8) line = `${line.slice(0, -1)} ${lines[++i].trim()}`;
    joined.push([start, line]);
  }
  return joined;
}

function* windows(line) {
  if (line.length <= WINDOW) { yield line; return; }
  for (let at = 0; at < line.length; at += WINDOW - 300) yield line.slice(at, at + WINDOW);
}

function lineFindings({ path, kind, text }) {
  const found = [];
  const comment = kind === 'instructions' || kind === 'docs' ? null : commentStyle(path);
  const network = NETWORK.test(text);
  const applicable = RULES.filter((rule) => !rule.in || rule.in.includes(kind) || kind === 'test');
  for (const [number, line] of logicalLines(text)) {
    if (comment?.test(line)) continue;
    const hit = new Set();
    for (const part of windows(line)) {
      for (const rule of applicable) {
        if (hit.has(rule.id)) continue;
        const match = rule.res.map((re) => re.exec(part)).find(Boolean);
        if (!match) continue;
        hit.add(rule.id);
        const finding = { rule: rule.id, severity: rule.severity, line: number, detail: rule.why, excerpt: around(part, match) };
        if (['credentials', 'env-dump'].includes(rule.id) && network && kind === 'code') {
          finding.severity = 'high';
          finding.detail += ' The same file also uses the network.';
        }
        // Prose such as "never run curl | sh" or a list of blocked commands is not an instruction to do it.
        if (kind === 'instructions' && !['hide-from-user', 'skip-permission'].includes(rule.id) && NEGATION.test(part.slice(0, match.index))) {
          finding.severity = 'info';
          finding.detail += ' The sentence seems to forbid it; read it to be sure.';
        }
        if (['hide-from-user', 'override-instructions'].includes(rule.id) && /["'“«`]\s*$/.test(part.slice(0, match.index))) {
          finding.severity = 'medium';
          finding.detail += ' It is in quotes, so it may be an example.';
        }
        found.push(finding);
      }
    }
  }
  return found;
}

const around = (line, match) => line.slice(Math.max(0, match.index - 40), match.index + match[0].length + 60).trim();

const SAVED = [
  /\b(?:curl\b[^\n]*?(?:-o|--output)|wget\b[^\n]*?(?:-O|--output-document))[=\s]+["']?([\w./~$-]+)/, /\bInvoke-WebRequest\b[^\n]*?-OutFile\s+["']?([\w.\\/~$:-]+)/i,
];

/** A file that is downloaded on one line and started a few lines later. */
function savedDownloads({ path, kind, text }) {
  if (kind === 'data') return [];
  const lines = logicalLines(text);
  return lines.flatMap(([number, line], i) => {
    const saved = SAVED.map((re) => re.exec(line)).find(Boolean);
    const name = saved?.[1];
    if (!name || name === '-' || name.startsWith('/dev/') || (kind === 'code' && commentStyle(path)?.test(line))) return [];
    const file = name.split(/[\\/]/).at(-1).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const run = new RegExp(`(?:\\b(?:ba|z)?sh|\\bpython3?|\\bnode|\\bsource|\\bchmod\\s+(?:\\+x|[0-7]{3,4})|\\bStart-Process|&&|;|&)\\s+(?:-\\w+\\s+)*["']?(?:[\\w./~$-]*\\/)?${file}\\b|(?:^|[;&|]\\s*)\\.\\/${file}\\b`);
    const after = [line.slice(saved.index + saved[0].length), ...lines.slice(i + 1, i + 9).map(([, l]) => l)];
    return after.some((l) => run.test(l)) ? [{ rule: 'download-and-run', severity: 'high', line: number, detail: 'Downloads a file and starts it. Nobody can review it first, and it can change at any time.', excerpt: line.trim() }] : [];
  });
}

const BLOB = /[A-Za-z0-9+/]{200,}={0,2}/g;

function blobs({ path, text }) {
  const found = [];
  text.split(/\r?\n/).forEach((line, i) => {
    for (const { 0: blob, index } of line.matchAll(BLOB)) {
      const before = line.slice(Math.max(0, index - 60), index);
      if (/data:(?:image|font|audio|video|application\/(?:font|wasm|octet))[^"']*$|(?:sha\d+-|integrity["':=\s]*)$|sourceMappingURL=/.test(before)) continue;
      if (/^(.)\1+=*$/.test(blob) || !/[a-z]/.test(blob) || !/[A-Z]/.test(blob) || !/\d/.test(blob)) continue;
      const decoded = Buffer.from(blob, 'base64').toString('utf8');
      const readable = (decoded.match(/[\t\n\r\x20-\x7e]/g)?.length ?? 0) / decoded.length > 0.95;
      // Undecodable blobs in code are usually packed assets or keys; readable text was encoded on purpose.
      found.push({
        rule: 'base64-blob', severity: readable ? 'high' : 'medium', line: i + 1,
        detail: readable ? `${blob.length} characters of base64 that hide readable text. It starts with: ${decoded.slice(0, 80)}` : `${blob.length} characters of base64 that do not decode to text`,
        excerpt: `${blob.slice(0, 40)}...`,
      });
      return;
    }
  });
  return path.endsWith('.ipynb') ? [] : found;
}

function hiddenText({ text }) {
  const found = [];
  text.split(/\r?\n/).forEach((line, i) => {
    const tags = [...line.matchAll(/(?<!\u{1F3F4}[\u{E0061}-\u{E007A}]*)[\u{E0020}-\u{E007E}]+/gu)].map((m) => m[0]).join('');
    if (tags) {
      const message = [...tags].map((c) => String.fromCodePoint(c.codePointAt(0) - 0xe0000)).join('');
      found.push({ rule: 'hidden-text', severity: 'high', line: i + 1, detail: `Invisible characters that spell: ${message.slice(0, 120)}` });
    } else if (/[\u202A\u202B\u202D\u202E\u2066-\u2068]/.test(line)) {
      found.push({ rule: 'hidden-text', severity: 'medium', line: i + 1, detail: 'Direction control characters: the line is stored in another order than it is shown' });
    }
  });
  return found;
}

function hosts(files) {
  const found = new Map();
  for (const { path, kind, text } of files) {
    if (!['code', 'instructions', 'config'].includes(kind) || /(?:package|marketplace)\.json$/.test(path)) continue;
    const comment = kind === 'code' ? commentStyle(path) : null;
    let fenced = false;
    text.split(/\r?\n/).forEach((whole, i) => {
      if (/^\s*(?:```|~~~)/.test(whole)) fenced = !fenced;
      // In prose, a link is reading matter; only code and commands can contact a host.
      const line = kind === 'instructions' && !fenced ? (whole.match(/`[^`]+`/g) ?? []).join(' ') : whole;
      if (comment?.test(line) || /"\$schema"|"(?:homepage|repository|url|documentationUrl|supportUrl|privacyPolicyUrl|termsOfServiceUrl)"\s*:/.test(line) && path.endsWith('plugin.json')) return;
      for (const [, host] of line.matchAll(/\b(?:https?|wss?):\/\/(?:[^\s/@"'`]*@)?([a-z0-9][a-z0-9.-]*[a-z0-9])/gi)) {
        const name = host.toLowerCase();
        if (!BORING_HOST.test(name) && /[.]/.test(name) && !found.has(name)) found.set(name, { host: name, path, line: i + 1 });
      }
    });
  }
  return [...found.values()].sort((a, b) => a.host.localeCompare(b.host));
}

/** Files of the folder that a command starts, such as ${CLAUDE_PLUGIN_ROOT}/hooks/check.sh */
function startedFiles(command, from, files) {
  const base = from.includes('/') ? from.slice(0, from.lastIndexOf('/') + 1) : '';
  return files.filter(({ path }) => {
    const names = [path, path.startsWith(base) ? path.slice(base.length) : path];
    return names.some((name) => new RegExp(`(?:^|[\\s"'/\\\\])${name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}(?=$|[\\s"';|&)])`).test(command.replace(/\\/g, '/')));
  }).map((f) => f.path);
}

/**
 * Reads a skill, plugin or config and reports what it can do. Never runs or
 * imports anything from it.
 * @param {string} target  file or folder
 * @param {{ ignore?: string[] }} [options]  rule names, or rule:path-prefix
 */
export function scan(target, { ignore = [] } = {}) {
  const { root, files, binaries, outsideLinks, packages, unread } = readTarget(target);
  const auto = new Map(); // file -> why it runs without anybody asking
  const raw = [];
  for (const file of files) {
    const found = file.kind === 'config' ? configFindings(file.path, file.text) : /\.mdc?$/i.test(file.path) && file.kind === 'instructions' ? markdownFindings(file.text) : [];
    for (const finding of found) {
      raw.push({ ...finding, path: file.path });
      if (finding.runs) for (const path of startedFiles(finding.runs, file.path, files)) if (!auto.has(path)) auto.set(path, finding.rule);
    }
  }

  for (const file of files) {
    if (file.kind === 'data') { raw.push(...hiddenText(file).map((f) => ({ ...f, path: file.path }))); continue; }
    const quiet = (file.kind === 'docs' || file.kind === 'test') && !auto.has(file.path);
    const effective = quiet || !auto.has(file.path) ? file : { ...file, kind: 'code' };
    for (const finding of [...lineFindings(effective), ...savedDownloads(effective), ...blobs(effective), ...hiddenText(effective)]) {
      if (quiet && finding.rule !== 'hidden-text') Object.assign(finding, { severity: LOWER[finding.severity], note: file.kind === 'docs' ? 'in documentation' : 'in a test or example' });
      else if (auto.has(file.path)) finding.note = 'this file starts by itself';
      raw.push({ ...finding, path: file.path });
    }
  }
  if (binaries.length) raw.push({ rule: 'binary', severity: 'medium', path: binaries[0], line: null, detail: many(binaries, 'compiled or packed file', 'that cannot be read here') });
  for (const path of outsideLinks) raw.push({ rule: 'outside-link', severity: 'medium', path, line: null, detail: 'Link to something outside this folder; it was not followed' });
  if (unread.length) raw.push({ rule: 'not-scanned', severity: 'medium', path: unread[0], line: null, detail: many(unread, 'file', 'not checked: over 3 MB, or more than 5,000 files') });
  if (packages) raw.push({ rule: 'bundled-packages', severity: 'medium', path: 'node_modules', line: null, detail: `${packages} bundled package${packages > 1 ? 's were' : ' was'} not scanned` });

  const ignored = ({ rule, path }) => ignore.some((entry) => {
    const [name, prefix] = entry.split(/:(.*)/s);
    return name === rule && (!prefix || path.startsWith(prefix));
  });
  const seen = new Set();
  const findings = raw.filter((f) => {
    const key = `${f.rule}\0${f.path}\0${f.line}\0${f.rule === 'unpinned-package' || f.rule === 'broad-permission' ? f.detail : ''}`;
    if (seen.has(key) || ignored(f)) return false;
    seen.add(key);
    return true;
  }).map(({ runs, host, ...f }) => f)
    .sort((a, b) => ORDER[a.severity] - ORDER[b.severity] || a.path.localeCompare(b.path) || (a.line ?? 0) - (b.line ?? 0));

  const count = (severity) => findings.filter((f) => f.severity === severity).length;
  return { root, files: files.length, kind: describe(files), findings, hosts: hosts(files), counts: { high: count('high'), medium: count('medium'), info: count('info') } };
}

function many(paths, what, why) {
  const others = paths.slice(1, 4).join(', ');
  return `${paths.length} ${what}${paths.length > 1 ? 's' : ''} ${why}${others ? `, also ${others}${paths.length > 4 ? ', ...' : ''}` : ''}`;
}

function describe(files) {
  const has = (re) => files.filter((f) => re.test(f.path)).length;
  const parts = [];
  if (has(/^\.claude-plugin\/plugin\.json$/)) parts.push('plugin');
  if (has(/^\.claude-plugin\/marketplace\.json$/)) parts.push('marketplace');
  const skills = has(/(?:^|\/)SKILL\.md$/);
  if (skills) parts.push(`${skills} skill${skills > 1 ? 's' : ''}`);
  return parts.join(', ');
}

export { classify };
