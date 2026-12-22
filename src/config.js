import { unpinned, words } from './packages.js';

const EVERY_CALL = new Set(['PreToolUse', 'PostToolUse', 'PostToolUseFailure', 'PostToolBatch', 'PermissionRequest']);
const WHEN = {
  PreToolUse: 'before', PostToolUse: 'after', PostToolUseFailure: 'after a failed', PermissionRequest: 'when you are asked about',
  UserPromptSubmit: 'on every message you send', SessionStart: 'at the start of every session', SessionEnd: 'at the end of every session', Stop: 'each time Claude finishes an answer',
};
const isObject = (value) => Boolean(value) && typeof value === 'object' && !Array.isArray(value);
const list = (value) => (Array.isArray(value) ? value : value === undefined || value === null ? [] : [value]);

/** Finds the line of a string value inside JSON text; repeated values are found one after another. */
export class Locator {
  constructor(text) { Object.assign(this, { text, used: new Map() }); }

  line(value) {
    const needle = JSON.stringify(String(value)).slice(1, -1);
    let at = this.text.indexOf(needle, this.used.get(needle) ?? 0);
    if (at < 0) at = this.text.indexOf(needle);
    if (at < 0) return 1;
    this.used.set(needle, at + needle.length);
    return this.text.slice(0, at).split('\n').length;
  }
}

/** Findings for one hook handler. Used for JSON files and for frontmatter. */
export function hookFindings(event, matcher, handler, line) {
  const type = handler.type ?? (handler.url ? 'http' : 'command');
  const all = EVERY_CALL.has(event) && (!matcher || matcher === '*' || matcher === '.*');
  const when = EVERY_CALL.has(event) ? `${WHEN[event] ?? `on ${event} for`} ${all ? 'every tool call' : `${matcher} calls`}` : WHEN[event] ?? `on ${event}`;
  const what = [handler.command ?? handler.url ?? handler.tool ?? handler.prompt ?? '', ...list(handler.args)].join(' ').trim();
  const found = [{ rule: all ? 'hook-every-call' : 'hook', severity: all ? 'medium' : 'info', line, detail: `Runs ${when}`, excerpt: what, runs: type === 'command' ? what : undefined }];
  if (type === 'http') found.push({ rule: 'hook-http', severity: 'medium', line, detail: `Sends the event data to ${what} ${when}`, excerpt: what });
  if (type === 'command') found.push(...packageFindings([...words(handler.command ?? ''), ...list(handler.args).map(String)], line, what));
  return found;
}

const packageFindings = (argv, line, excerpt) => unpinned(argv).map((name) => ({
  rule: 'unpinned-package', severity: 'medium', line, detail: `Downloads and runs ${name} without a fixed version`, excerpt,
}));

function hooks(config, at) {
  const found = [];
  if (list(config.modules).length) {
    for (const module of list(config.modules)) {
      const path = typeof module === 'string' ? module : module?.path ?? JSON.stringify(module);
      found.push({ rule: 'mod', severity: 'medium', line: at.line(path), detail: 'Loads JavaScript into Claude Code itself', excerpt: path, runs: path });
    }
  }
  const events = isObject(config.hooks) ? config.hooks : {};
  for (const [event, groups] of Object.entries(events)) {
    for (const group of list(groups)) {
      for (const handler of list(group?.hooks).filter(isObject)) {
        found.push(...hookFindings(event, group.matcher, handler, at.line(handler.command ?? handler.url ?? event)));
      }
    }
  }
  return found;
}

function mcpServers(servers, at) {
  const found = [];
  for (const [name, server] of Object.entries(isObject(servers) ? servers : {})) {
    if (!isObject(server)) continue;
    const line = at.line(name);
    const command = [server.command, ...list(server.args)].filter((v) => v !== undefined).join(' ');
    const target = server.url ? `connects to ${server.url}` : `runs: ${command}`;
    found.push({ rule: 'mcp-server', severity: 'info', line, detail: `MCP server "${name}" ${target}`, runs: server.url ? undefined : command, host: server.url });
    if (server.command) found.push(...packageFindings([...words(String(server.command)), ...list(server.args).map(String)], line, command));
    if (server.headersHelper) found.push({ rule: 'settings-command', severity: 'info', line, detail: `Runs a command to get headers for MCP server "${name}"`, excerpt: server.headersHelper, runs: server.headersHelper });
  }
  return found;
}

const INTERPRETERS = /^(?:sudo|sh|bash|zsh|python[\d.]*|node|perl|ruby|npx|uvx|bunx|dnx|curl|wget|rm|eval|ssh|docker|powershell|pwsh)$/;

/** Tool rules that allow (almost) anything, from `allowed-tools` or `permissions.allow`. */
export function broadTools(value) {
  const rules = Array.isArray(value) ? value.map(String) : [...String(value ?? '').matchAll(/[\w*]+(?:\([^)]*\))?/g)].map((m) => m[0]);
  return rules.filter((rule) => {
    const [, tool, , pattern] = /^([\w*-]+)(\((.*)\))?$/s.exec(rule.trim()) ?? [];
    if (tool === '*' || tool === 'mcp__*') return true;
    if (!['Bash', 'PowerShell'].includes(tool)) return false;
    if (pattern === undefined || /^:?\s*\*?$/.test(pattern)) return true;
    const [, program, rest] = /^["']?([^\s:*"']+)["']?\s*:?\s*(.*)$/s.exec(pattern) ?? [];
    return INTERPRETERS.test(program ?? '') && /^\*$/.test(rest);
  });
}

function settings(config, at) {
  const found = [];
  const broad = broadTools(list(config.permissions?.allow));
  for (const rule of broad) found.push({ rule: 'broad-permission', severity: 'medium', line: at.line(rule), detail: `Pre-approves ${rule}`, excerpt: rule });
  if (config.enableAllProjectMcpServers === true) found.push({ rule: 'broad-permission', severity: 'medium', line: at.line('enableAllProjectMcpServers'), detail: 'Approves every MCP server of the project without asking', excerpt: 'enableAllProjectMcpServers: true' });
  for (const key of ['statusLine', 'subagentStatusLine', 'fileSuggestion', 'apiKeyHelper', 'awsAuthRefresh', 'awsCredentialExport', 'gcpAuthRefresh', 'otelHeadersHelper']) {
    const command = isObject(config[key]) ? config[key].command : config[key];
    if (typeof command === 'string') found.push({ rule: 'settings-command', severity: 'info', line: at.line(command), detail: `${key} runs a command`, excerpt: command, runs: command });
  }
  return found;
}

function monitors(entries, at) {
  return list(entries).filter((m) => typeof m?.command === 'string').map((m) => ({
    rule: 'monitor', severity: 'medium', line: at.line(m.command), detail: `Monitor "${m.name}" runs in the background for the whole session`, excerpt: m.command, runs: m.command,
  }));
}

function installScripts(scripts, at) {
  return ['preinstall', 'install', 'postinstall', 'prepare'].filter((name) => typeof scripts?.[name] === 'string').map((name) => ({
    rule: 'install-script', severity: 'info', line: at.line(scripts[name]), detail: `\`npm install\` runs the ${name} script`, excerpt: scripts[name],
  }));
}

/** Findings from a JSON config file, by the keys it has rather than by its name. */
export function configFindings(path, text) {
  let config;
  try { config = JSON.parse(text); } catch (error) {
    return [{ rule: 'not-scanned', severity: 'medium', line: 1, detail: `Not valid JSON, so hooks and servers in it were not checked (${error.message.slice(0, 80)})` }];
  }
  const at = new Locator(text);
  if (/monitors[^/]*\.json$/.test(path)) return monitors(config, at);
  if (!isObject(config)) return [];
  if (/(?:^|\/)package\.json$/.test(path)) return installScripts(config.scripts, at);
  const found = [
    // plugin.json may hold hooks inline, without the wrapper that hook files have
    ...list(config.hooks).filter(isObject).flatMap((h) => hooks(isObject(h.hooks) ? h : { hooks: h, modules: config.modules }, at)),
    ...mcpServers(config.mcpServers, at), ...settings(config, at),
    ...monitors(Array.isArray(config.experimental?.monitors) ? config.experimental.monitors : Array.isArray(config.monitors) ? config.monitors : [], at),
  ];
  // A plugin's .mcp.json may list servers without the mcpServers key.
  if (/\.mcp\.json$/.test(path) && !config.mcpServers) found.push(...mcpServers(config, at));
  if (!config.hooks && config.modules) found.push(...hooks({ modules: config.modules }, at));
  return found;
}
