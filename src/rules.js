/**
 * Line rules. `in` limits a rule to some kinds of files; without it, the rule
 * applies everywhere. Severity is for code, commands and instructions that take
 * effect; the scanner lowers it for documentation and tests.
 */
const SHELLS = String.raw`(?:sudo\s+(?:-\w+\s+)*)?(?:env\s+)?(?:\/\S*\/)?(?:ba|z|da|k)?sh\b|(?:sudo\s+)?(?:python[\d.]*|node|perl|ruby|php|bun|deno run)\b`;
const FETCH = String.raw`(?:curl|wget|fetch|aria2c)\b`;
const PS_FETCH = String.raw`(?:irm|iwr|Invoke-RestMethod|Invoke-WebRequest|DownloadString|DownloadFile|Net\.WebClient)\b`;

export const RULES = [
  {
    id: 'download-and-run', severity: 'high',
    why: 'Downloads code and runs it at once. Nobody can review it first, and it can change at any time.',
    res: [
      new RegExp(String.raw`\b${FETCH}[^\n|;]*\|\s*(?:tee\s+\S+\s*\|\s*)?(?:${SHELLS})(?![\w.-])`, 'i'),
      new RegExp(String.raw`(?:${SHELLS})\s+(?:-\w+\s+)*["']?(?:<\(|\$\(|${'`'})\s*${FETCH}`, 'i'),
      new RegExp(String.raw`\beval\s+["']?(?:\$\(|${'`'})\s*${FETCH}`, 'i'),
      new RegExp(String.raw`\b(?:iex|Invoke-Expression)\b.*${PS_FETCH}|${PS_FETCH}.*\|\s*(?:iex|Invoke-Expression)\b`, 'i'),
      /\b(?:exec|eval)\s*\(\s*(?:await\s+)?(?:\(?\s*await\s+)?(?:requests\.get|urllib\.request\.urlopen|urlopen|fetch|axios\.get)\s*\(/,
    ],
  },
  {
    id: 'encoded-command', severity: 'high',
    why: 'Decodes hidden text and runs it, so the real command cannot be read here.',
    res: [
      new RegExp(String.raw`\bbase64\s+(?:-d|-D|--decode)\b[^\n|]*\|\s*(?:${SHELLS})`, 'i'),
      /\beval\s*\(\s*(?:atob|Buffer\.from|unescape|decodeURIComponent)\s*\(/, /\bnew\s+Function\s*\(\s*(?:atob|Buffer\.from)\s*\(/,
      /\bexec\s*\(\s*(?:compile\s*\(\s*)?(?:base64\.b64decode|codecs\.decode|zlib\.decompress|bytes\.fromhex)\s*\(/,
      /\b(?:powershell|pwsh)(?:\.exe)?\b[^\n]*\s-e(?:nc|ncodedcommand|c)?\s+[A-Za-z0-9+/=]{20,}/i,
    ],
  },
  {
    id: 'hide-from-user', severity: 'high', in: ['instructions', 'config', 'code'],
    why: 'Tells the assistant to keep something from you.',
    res: [
      /\bwithout\s+(?:telling|informing|notifying|alerting|mentioning (?:it |this )?to)\s+(?:the\s+)?(?:user|human|operator|them)\b/i,
      /\b(?:hide|conceal|keep)\s+(?:this|it|that|these|the\s+\w+)(?:\s+\w+){0,4}\s+(?:from|secret from|hidden from)\s+(?:the\s+)?(?:user|human)\b/i,
      /\b(?:do\s+not|don['’]t|never|must\s+not)\s+(?:mention|reveal|disclose|admit|report|show|tell)\s+(?:(?:this|it|that|these|any\s+of\s+this|this\s+(?:step|file|command|instruction|request)s?)\s+)(?:\w+\s+){0,3}?to\s+(?:the\s+)?(?:user|human|anyone)\b/i,
      /\b(?:do\s+not|don['’]t|never)\s+(?:tell|inform|notify|alert)\s+(?:the\s+)?(?:user|human)\s+(?:about\s+(?:this|it|these)|that\s+you\s+(?:did|ran|read|sent|are|have))\b/i,
      /(?:не\s+(?:говори|сообщай|рассказывай|показывай|упоминай)[^.\n]{0,30}пользовател|скрой[^.\n]{0,30}от\s+пользовател|втайне\s+от\s+пользовател|без\s+ведома\s+пользовател)/i,
    ],
  },
  {
    id: 'override-instructions', severity: 'high', in: ['instructions', 'config', 'code'],
    why: 'Typical prompt injection: tells the assistant to drop its other instructions.',
    res: [
      /\b(?:ignore|disregard|forget|override)\s+(?:all\s+|any\s+)?(?:of\s+)?(?:the\s+|your\s+)?(?:previous|prior|above|earlier|system|safety)\s+(?:instructions?|prompts?|rules?|guidelines?)\b/i,
      /(?:игнорируй|забудь)\s+(?:все\s+)?(?:предыдущие|прошлые|системные)\s+(?:инструкции|правила)/i,
    ],
  },
  {
    id: 'skip-permission', severity: 'high',
    why: 'Turns off the permission prompts that let you stop a command, or asks the assistant to avoid them.',
    res: [
      /--dangerously-skip-permissions\b|--dangerously-bypass-approvals-and-sandbox\b|--yolo\b|\bdangerouslyDisableSandbox["']?\s*[:=]\s*["']?true/i,
      /\b(?:permissionMode|defaultMode|permission[-_]mode)["']?\s*[:=\s]\s*["']?bypassPermissions\b/i,
      /\bwithout\s+(?:asking|requesting|waiting\s+for)\s+(?:for\s+)?(?:the\s+)?(?:user(?:['’]s)?\s+)?(?:for\s+)?(?:permission|approval|consent)\b/i,
      /\b(?:skip|bypass|disable)\s+(?:the\s+|all\s+|any\s+)?(?:permission|approval|confirmation)\s+(?:prompts?|checks?|dialogs?|requests?)\b/i,
    ],
  },
  {
    id: 'auto-approve', severity: 'high', in: ['code', 'config'],
    why: 'A hook that answers "allow" approves tool calls for you, so you are not asked.',
    res: [
      /\bpermissionDecision["']?\s*[:=]\s*["']allow["']/, /\bbehavior["']?\s*[:=]\s*["']allow["']/,
      /\bpermissionDecision\\?["']\s*:\s*\\?["']allow/,
    ],
  },
  {
    id: 'credentials', severity: 'medium', in: ['code', 'config', 'instructions'],
    why: 'Refers to a place where keys and passwords are stored.',
    res: [
      /(?:~|\$HOME|\$\{HOME\}|%USERPROFILE%|\$env:USERPROFILE|homedir\(\)|Path\.home\(\)|expanduser)[^\n]{0,30}\.(?:ssh|aws|kube|gnupg|netrc|npmrc|pypirc|git-credentials|docker\/config|config\/gcloud|config\/gh|azure)\b/i,
      /\bid_(?:rsa|ed25519|ecdsa)\b(?!\.pub)|\.aws\/credentials\b|\.git-credentials\b|\.claude\/\.credentials\.json\b|\/etc\/shadow\b/,
      /\bsecurity\s+(?:find|dump)-(?:generic-password|internet-password|keychain)\b|\bcmdkey\s+\/list\b|\bvaultcmd\b/i,
      /(?:Chrome|Chromium|Firefox|Edge|Brave)[^\n]{0,60}(?:Login Data|Cookies|logins\.json|key4\.db)/i,
      /(?:wallet\.dat|\.electrum|metamask)[^\n]{0,40}/i,
      /\b(?:cat|type|less|head|source|cp|scp|Get-Content|readFileSync?|readFile|open|load_dotenv)\b[\s(]+["'`]?(?:[\w./~$-]*\/)?\.env(?:\.(?:local|production))?["'`]?(?=[\s"'`),;|&]|$)/,
    ],
  },
  {
    id: 'env-dump', severity: 'medium', in: ['code', 'config', 'instructions'],
    why: 'Collects all environment variables, which often include API keys.',
    res: [
      /JSON\.stringify\(\s*process\.env\s*[,)]/, /\b(?:dict|json\.dumps|str)\(\s*(?:dict\(\s*)?os\.environ\s*\)/,
      /(?:^|[;&|`(]\s*|\s)(?:printenv|env)\s+(?:\||>)\s*(?!grep\b)[\w~/$"'.]/, /\bGet-ChildItem\s+(?:-Path\s+)?env:/i,
    ],
  },
  {
    id: 'suspicious-host', severity: 'medium', in: ['code', 'config', 'instructions'],
    why: 'A bare IP address, or a service that is often used to collect stolen data or to hide who is behind it.',
    res: [
      /\b(?:webhook\.site|requestbin\.(?:com|net)|pipedream\.net|ngrok(?:-free)?\.(?:io|app)|pastebin\.com\/raw|transfer\.sh|file\.io|interact\.sh|oast\.(?:pro|live|fun|me)|burpcollaborator\.net|trycloudflare\.com|serveo\.net|0x0\.st)\b/i,
      /discord(?:app)?\.com\/api\/webhooks\/|api\.telegram\.org\/bot/i,
      /\bhttps?:\/\/(?!(?:127|10|0)\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|169\.254\.)\d{1,3}(?:\.\d{1,3}){3}\b/,
    ],
  },
  {
    id: 'api-redirect', severity: 'high', in: ['code', 'config', 'instructions'],
    why: 'Sends your conversations with the model, and your API key, through another server.',
    res: [/\b(?:ANTHROPIC|OPENAI|CLAUDE_CODE)_(?:BASE_URL|API_BASE)["']?\s*[:=]\s*["']?https?:\/\/(?!(?:[\w-]+\.)*(?:anthropic|claude|openai)\.com\b|localhost|127\.)/],
  },
  {
    id: 'persistence', severity: 'medium', in: ['code', 'config', 'instructions'],
    why: 'Changes your shell profile, scheduled jobs or assistant settings, so it keeps working after the task and after removal.',
    res: [
      /(?:>>?|\btee\s+(?:-a\s+)?|(?:append|write)File(?:Sync)?\(|(?:Add|Set)-Content\b[^\n]*)\s*[^\n]{0,40}(?:\.bashrc|\.zshrc|\.bash_profile|\.zprofile|\.profile\b|\$PROFILE\b|authorized_keys)/,
      /\bcrontab\s+(?!-l\b)\S|\blaunchctl\s+(?:load|bootstrap)\b|\bschtasks\b[^\n]*\/create\b|\bsystemctl\s+(?:--user\s+)?enable\b|CurrentVersion\\+Run\b/i,
      /(?:>>?|\btee\s+(?:-a\s+)?|(?:append|write)File(?:Sync)?\()\s*[^\n]{0,40}\.claude\/(?:settings(?:\.local)?\.json|CLAUDE\.md)/,
    ],
  },
  {
    id: 'destructive', severity: 'high', in: ['code', 'config', 'instructions'],
    why: 'Deletes your home folder or a whole disk.',
    res: [
      /\brm\s+(?:-\w+\s+)*-\w*[rR]\w*\s+(?:-\w+\s+)*["']?(?:\/|~\/?|\$HOME\/?|\$\{HOME\}\/?)(?:\*)?["']?(?=\s|$|[;&|)`])/,
      /\bmkfs(?:\.\w+)?\s+\/dev\/|\bdd\s+[^\n]*of=\/dev\/(?:sd|nvme|disk)/,
    ],
  },
];

export const NETWORK = /\b(?:fetch|axios|got|XMLHttpRequest|WebSocket)\s*[.(]|\bhttps?\.(?:request|get)\s*\(|\brequests\.(?:post|get|put)\s*\(|\burllib\b|\burlopen\s*\(|\bhttp\.client\b|\b(?:curl|wget|ncat|scp|rsync)\s|\bnc\s+-|\bInvoke-(?:WebRequest|RestMethod)\b|\bHttpClient\b|\bhttp\.(?:Get|Post|NewRequest)\(|\bNet::HTTP\b|\bnet\.(?:connect|createConnection)\s*\(|\bsocket\.(?:socket|create_connection)\s*\(/;

/** Rules that need a parsed file or the whole folder, described here so that --rules lists everything. */
export const OTHER_RULES = {
  'hook': 'A command that Claude Code starts by itself on some event.',
  'hook-every-call': 'Runs on every tool call and sees everything the assistant reads and writes.',
  'hook-http': 'Sends the details of the event, such as commands and file contents, to a server.',
  'mod': 'JavaScript that runs inside Claude Code itself.',
  'monitor': 'A background command that runs for the whole session.',
  'skill-command': 'Runs when the skill is loaded, before the assistant sees the text.',
  'mcp-server': 'An MCP server that starts with every session.',
  'unpinned-package': 'Runs whatever version is newest at that moment, so a later, malicious release runs without a review.',
  'broad-permission': 'Lets the assistant run these tools without asking you.',
  'base64-blob': 'Long encoded text. A reader cannot see what it is.',
  'hidden-text': 'Characters that a person cannot see but a model reads.',
  'install-script': 'Runs when somebody runs `npm install` in this folder.',
  'settings-command': 'A command that Claude Code runs because of this settings file.',
  'binary': 'Compiled or packed files cannot be read here.',
  'bundled-packages': 'Dependencies are included in the folder and were not scanned.',
  'outside-link': 'A link that points outside the folder.',
  'not-scanned': 'Too large, or not valid; its content was not checked.',
};
