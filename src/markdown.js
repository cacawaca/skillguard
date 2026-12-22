import { broadTools, hookFindings } from './config.js';

/** Findings from the frontmatter and the commands of a skill, command or agent file. */
export function markdownFindings(text) {
  const lines = text.split(/\r?\n/);
  const found = [];
  const end = lines[0]?.trim() === '---' ? lines.findIndex((line, i) => i > 0 && line.trim() === '---') : -1;
  if (end > 0) found.push(...frontmatter(lines.slice(1, end)));

  let fenced = false; // inside ```! ... ```
  let other = false;  // inside any other fence, where !`command` is only an example
  lines.forEach((line, i) => {
    if (i <= end) return;
    if (/^\s*(?:```|~~~)/.test(line)) {
      if (fenced || other) fenced = other = false;
      else if (/^\s*```!/.test(line)) fenced = true;
      else other = true;
      return;
    }
    const commands = fenced ? [line.trim()] : other ? [] : [...line.matchAll(/(?:^|\s)!`([^`]+)`/g)].map((m) => m[1]);
    for (const command of commands.filter(Boolean)) found.push({ rule: 'skill-command', severity: 'info', line: i + 1, detail: 'Runs when the skill is loaded', excerpt: command, runs: command });
  });
  return found;
}

const unquote = (value) => value.trim().replace(/^(["'])(.*)\1$/, '$2');

function frontmatter(lines) {
  const found = [];
  let key = '';
  let event = '';
  let matcher = '';
  const tools = [];
  let toolsLine = 0;
  lines.forEach((line, i) => {
    const top = /^([\w-]+):\s*(.*)$/.exec(line);
    if (top) key = top[1];
    if (key === 'allowed-tools') {
      toolsLine ||= i + 2;
      const value = top ? top[2] : line.replace(/^\s*-\s*/, '');
      if (value.trim()) tools.push(unquote(value.trim().replace(/^\[(.*)\]$/, '$1').replace(/["']/g, '')));
    }
    if (key !== 'hooks' || top) return;
    const [, name, value] = /^\s*(?:-\s+)?([\w]+):\s*(.*)$/.exec(line) ?? [];
    if (/^[A-Z]/.test(name ?? '')) { event = name; matcher = ''; }
    else if (name === 'matcher') matcher = unquote(value);
    else if (name === 'command' || name === 'url') found.push(...hookFindings(event, matcher, { [name]: unquote(value) }, i + 2));
  });
  for (const rule of broadTools(tools.join(', '))) {
    found.push({ rule: 'broad-permission', severity: 'medium', line: toolsLine, detail: `allowed-tools pre-approves ${rule}: no question before such a command while the skill is active`, excerpt: rule });
  }
  return found;
}
