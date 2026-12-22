#!/usr/bin/env node
import { existsSync, readFileSync } from 'node:fs';
import { basename } from 'node:path';
import { parseArgs } from 'node:util';
import { rules, scan } from '../src/index.js';

const USAGE = `skillguard - see what a skill, plugin, hook or MCP config can do before you install it

Usage:
  skillguard <folder or file>    for example a cloned plugin, a SKILL.md or an .mcp.json

Options:
  --fail-on <level>  exit with 1 at this level: high, medium (default) or never
  --ignore <rule>    hide a rule, or a rule in one place: --ignore hook:hooks/ (repeatable)
  --all              also print notes from documentation, tests and forbidding sentences
  --rules            list all rules
  --json             machine-readable output
  --version, --help

It only reads files: nothing from the target is run, installed or downloaded.
Finding nothing does not mean that the target is safe.

Exit codes: 0 nothing at the chosen level, 1 findings, 2 bad usage.
`;

const LABEL = { high: 'HIGH  ', medium: 'MEDIUM', info: 'note  ' };
const ON_ITS_OWN = new Set(['hook', 'hook-every-call', 'hook-http', 'mod', 'monitor', 'skill-command', 'mcp-server', 'settings-command', 'install-script']);
const fail = (message) => { console.error(message); return 2; };

// The target may be hostile: its text must not be able to move the cursor, recolour or reorder the report.
const clean = (text) => String(text).replace(/\s+/g, ' ')
  .replace(/[\x00-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]|[\u{e0000}-\u{e007f}]/gu, (c) => `\\u{${c.codePointAt(0).toString(16)}}`);
const cut = (text, width) => (text.length > width ? `${text.slice(0, width - 3)}...` : text);
const place = ({ path, line }) => clean(line ? `${path}:${line}` : path);

function main() {
  const { values, positionals } = parseArgs({
    allowPositionals: true,
    options: {
      'fail-on': { type: 'string', default: 'medium' }, ignore: { type: 'string', multiple: true, default: [] }, all: { type: 'boolean' }, rules: { type: 'boolean' },
      json: { type: 'boolean' }, help: { type: 'boolean', short: 'h' }, version: { type: 'boolean', short: 'v' },
    },
  });
  if (values.help) { process.stdout.write(USAGE); return 0; }
  if (values.version) { console.log(JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')).version); return 0; }
  if (values.rules) { for (const [id, why] of Object.entries(rules)) console.log(`${id.padEnd(22)}${why}`); return 0; }
  if (positionals.length !== 1) return fail(`Expected one folder or file, got ${positionals.length}.\n\n${USAGE}`);
  if (!['high', 'medium', 'never'].includes(values['fail-on'])) return fail('--fail-on must be high, medium or never.');
  const unknown = values.ignore.find((entry) => !(entry.split(':')[0] in rules));
  if (unknown) return fail(`Unknown rule in --ignore ${unknown}. See --rules.`);
  const [target] = positionals;
  if (/^(?:https?:|git@|github:)/.test(target)) return fail('skillguard does not download anything. Clone the repository first (git clone does not run its code), then give the folder.');
  if (!existsSync(target)) return fail(`No such file or folder: ${target}`);

  const report = scan(target, { ignore: values.ignore });
  if (values.json) console.log(JSON.stringify(report, null, 2));
  else print(report, target, values);
  const { high, medium } = report.counts;
  return { high, medium: high + medium, never: 0 }[values['fail-on']] ? 1 : 0;
}

function print(report, target, { all, ignore }) {
  const name = basename(report.root) || target;
  console.log(`${clean(name)}: ${report.files} file${report.files === 1 ? '' : 's'} read${report.kind ? ` (${report.kind})` : ''}`);

  const own = report.findings.filter((f) => ON_ITS_OWN.has(f.rule));
  if (own.length) {
    console.log('\nStarts without being asked');
    let last = '';
    for (const f of own.slice(0, all ? Infinity : 20)) {
      if (f.detail !== last) console.log(`  ${clean(f.detail)}`);
      last = f.detail;
      console.log(f.excerpt && !f.detail.includes(f.excerpt) ? `    > ${cut(clean(f.excerpt), 120)}  (${place(f)})` : `    (${place(f)})`);
    }
    if (!all && own.length > 20) console.log(`  ...and ${own.length - 20} more (--all)`);
  }
  if (report.hosts.length) {
    const shown = report.hosts.slice(0, all ? Infinity : 12);
    console.log(`\nInternet addresses in code and commands\n${shown.map((h) => `  ${clean(h.host)}  (${place(h)})`).join('\n')}`);
    if (report.hosts.length > shown.length) console.log(`  ...and ${report.hosts.length - shown.length} more (--all)`);
  }

  const rest = report.findings.filter((f) => !own.includes(f) || f.severity !== 'info');
  const important = rest.filter((f) => f.severity !== 'info');
  if (important.length) console.log('\nLook at these');
  for (const f of all ? rest : important) {
    console.log(`  ${LABEL[f.severity]} ${place(f)}  [${f.rule}]${f.note ? ` (${f.note})` : ''}\n         ${clean(f.detail)}`);
    if (f.excerpt) console.log(`         > ${cut(clean(f.excerpt), 160)}`);
  }
  const hidden = rest.length - important.length;
  if (!all && hidden) console.log(`\n${hidden} note${hidden > 1 ? 's' : ''} from documentation, tests or forbidding sentences not shown (--all).`);
  if (ignore.length) console.log(`\nIgnored on request: ${ignore.join(', ')}`);

  const { high, medium } = report.counts;
  console.log(`\n${high
    ? `${high} serious finding${high > 1 ? 's' : ''}. Read ${high > 1 ? 'these places' : 'this place'} and make sure you know why ${high > 1 ? 'they are' : 'it is'} there before you install this.`
    : medium ? `Nothing serious matched, but ${medium} place${medium > 1 ? 's deserve' : ' deserves'} a look before you install this.`
      : 'No dangerous pattern matched. That is not a proof of safety: code can do harm in ways these rules do not know.'}`);
}

try {
  process.exitCode = main();
} catch (error) {
  console.error(error.code?.startsWith('ERR_PARSE_ARGS') ? `${error.message}\n\n${USAGE}` : `skillguard: ${error.message}`);
  process.exitCode = 2;
}
