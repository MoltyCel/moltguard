// The environment a child process of moltguard receives, set explicitly.
//
// Without an `env` option, child_process hands the child the whole of
// process.env. moltguard loads its .env through dotenv, so any secret there
// would reach every child, including `uvx mcp-scan`, which uvx fetches from
// PyPI. Ops job S4: no child process receives a key.
//
// Only what a tool lookup and a uv run need is passed on.

const PASSED = ['PATH', 'HOME', 'LANG', 'LC_ALL', 'TMPDIR', 'XDG_CACHE_HOME', 'UV_CACHE_DIR'] as const;

export function childEnv(source: NodeJS.ProcessEnv = process.env): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {};
  for (const name of PASSED) {
    const value = source[name];
    if (value !== undefined) env[name] = value;
  }
  return env;
}
