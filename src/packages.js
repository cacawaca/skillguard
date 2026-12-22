const EXACT = /^v?\d+\.\d+\.\d+(?:[-+.][\w.-]+)?$/;

/** Words of a shell command, good enough to find a package name. */
export const words = (command) => [...command.matchAll(/"([^"]*)"|'([^']*)'|(\S+)/g)].map((m) => m[1] ?? m[2] ?? m[3]);

/**
 * Packages that a command downloads and runs without a fixed version.
 * @param {string[]} argv
 * @returns {string[]} for example ['some-server@latest']
 */
export function unpinned(argv) {
  const found = [];
  for (let i = 0; i < argv.length; i++) {
    const tool = argv[i].replace(/\\/g, '/').split('/').at(-1).replace(/\.(?:cmd|exe)$/i, '');
    const rest = argv.slice(i + 1);
    if (['npx', 'bunx', 'pnpx', 'dnx'].includes(tool)) found.push(npmPackage(rest));
    else if ((tool === 'npm' && ['exec', 'x'].includes(rest[0])) || (['pnpm', 'yarn'].includes(tool) && rest[0] === 'dlx')) found.push(npmPackage(rest.slice(1)));
    else if (tool === 'uvx' || (tool === 'uv' && rest[0] === 'tool' && rest[1] === 'run') || (tool === 'pipx' && rest[0] === 'run')) found.push(pythonPackage(tool === 'uvx' ? rest : rest.slice(tool === 'uv' ? 2 : 1)));
    else if (['docker', 'podman'].includes(tool) && rest[0] === 'run') found.push(dockerImage(rest.slice(1)));
    else continue;
    break; // later words are arguments of this tool
  }
  return found.filter(Boolean);
}

function firstArgument(args, { valued = [], named = [] }) {
  for (let i = 0; i < args.length; i++) {
    const [flag, inline] = args[i].split(/=(.*)/s);
    if (named.includes(flag)) return inline ?? args[i + 1];
    if (valued.includes(flag) && inline === undefined) i++;
    else if (!args[i].startsWith('-')) return args[i];
  }
  return null;
}

function npmPackage(args) {
  // `--no-install` uses what is already in the project.
  if (args.includes('--no-install') || args.includes('--no')) return null;
  const spec = firstArgument(args, { named: ['-p', '--package'], valued: ['-c', '--call', '--registry'] });
  if (!spec || /^[./~$]|^[a-z]:[\\/]/i.test(spec)) return null;
  if (/^(?:github:|git\+|https?:)|^[\w.-]+\/[\w.-]+/.test(spec)) return /#[0-9a-f]{7,40}$/.test(spec) ? null : spec;
  const version = /^@?[^@]+@(.+)$/.exec(spec)?.[1];
  return version && EXACT.test(version) ? null : spec;
}

function pythonPackage(args) {
  const spec = firstArgument(args, { named: ['--from', '--spec'], valued: ['--with', '--python', '-p', '--index-url'] });
  if (!spec || /^[./~$]/.test(spec)) return null;
  if (/^git\+/.test(spec)) return /@[0-9a-f]{7,40}$/.test(spec) ? null : spec;
  const version = /(?:==|@)(.+)$/.exec(spec)?.[1];
  return version && /^\d+(?:\.\d+)+[\w.+-]*$/.test(version) ? null : spec;
}

function dockerImage(args) {
  const image = firstArgument(args, { valued: ['-e', '--env', '-v', '--volume', '-p', '--publish', '--name', '--network', '--mount', '-w', '--workdir', '-u', '--user', '--env-file', '--entrypoint', '--platform', '-h', '--hostname', '--add-host'] });
  if (!image || /@sha256:/.test(image)) return null;
  const tag = /:([^/:]+)$/.exec(image)?.[1];
  return tag && tag !== 'latest' ? null : image;
}
