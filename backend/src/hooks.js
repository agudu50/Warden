/**
 * `warden install-hooks` / `warden uninstall-hooks`: a git pre-push hook that
 * runs `warden check` and blocks the push on BLOCKED (or if the check can't run).
 *
 * Existing hooks are never overwritten silently: a foreign pre-push hook is
 * left alone unless --force is given, in which case it is backed up and
 * restored by uninstall-hooks.
 */
import { readFile, writeFile, rename, unlink, chmod, mkdir } from 'node:fs/promises';
import { existsSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

export const HOOK_MARKER = '# warden-managed-hook';
const BIN = fileURLToPath(new URL('../bin/warden.js', import.meta.url));

export class HookError extends Error {}

function gitPath(cwd, ...args) {
  try {
    return execFileSync('git', args, { cwd, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim();
  } catch {
    throw new HookError('not inside a git repository (run this from your project, after `git init`)');
  }
}

/** Absolute hooks directory (honours core.hooksPath and worktrees). */
export function hooksDir(cwd) {
  // --git-path is relative to the directory git ran in (or absolute for core.hooksPath).
  return path.resolve(cwd, gitPath(cwd, 'rev-parse', '--git-path', 'hooks'));
}

const sh = (p) => p.replace(/\\/g, '/').replace(/"/g, '\\"');

/** The hook script. Paths are absolute so it works from any shell git uses. */
export function hookScript({ node = process.execPath, bin = BIN, failOn } = {}) {
  return `#!/bin/sh
${HOOK_MARKER} (installed by \`warden install-hooks\`; remove with \`warden uninstall-hooks\`)
# Runs the Warden security gate before every push and blocks the push when it
# finds issues at or above the fail-on severity.
#
# Emergency bypass, not recommended: git push --no-verify
# The bypass skips only this local hook; the CI gate still checks the pull request.

NODE="${sh(node)}"
WARDEN="${sh(bin)}"

if [ ! -f "$WARDEN" ]; then
  echo "warden: $WARDEN not found. Reinstall with 'warden install-hooks', or bypass once with 'git push --no-verify'." >&2
  exit 1
fi

cd "$(git rev-parse --show-toplevel)" || exit 1
"$NODE" "$WARDEN" check --gate pre-push${failOn ? ` --fail-on ${failOn}` : ''}
status=$?

if [ $status -eq 1 ]; then
  echo "" >&2
  echo "warden: push BLOCKED. Fix the findings above (or suppress reviewed ones with // warden-ignore <RULE>)." >&2
  echo "warden: to bypass in an emergency: git push --no-verify   (the CI gate will still run)" >&2
elif [ $status -ne 0 ]; then
  echo "warden: the security check could not run (exit $status), so the push was stopped." >&2
  echo "warden: to bypass in an emergency: git push --no-verify" >&2
fi
exit $status
`;
}

/**
 * @param {{cwd?: string, force?: boolean, failOn?: string}} [opts]
 * @returns {Promise<{path: string, backup: string|null, updated: boolean}>}
 */
export async function installHooks({ cwd = process.cwd(), force = false, failOn } = {}) {
  const dir = hooksDir(cwd);
  await mkdir(dir, { recursive: true });
  const hook = path.join(dir, 'pre-push');
  let backup = null;
  let updated = false;
  if (existsSync(hook)) {
    const current = await readFile(hook, 'utf8');
    if (current.includes(HOOK_MARKER)) {
      updated = true;
    } else if (!force) {
      throw new HookError(`${hook} already exists and was not installed by Warden. Re-run with --force to back it up and replace it, or add this line to it:\n  node "${BIN}" check --gate pre-push`);
    } else {
      backup = `${hook}.warden-backup`;
      await rename(hook, backup);
    }
  }
  await writeFile(hook, hookScript({ failOn }), 'utf8');
  await chmod(hook, 0o755);
  return { path: hook, backup, updated };
}

/** @returns {Promise<{removed: boolean, restored: boolean, path: string}>} */
export async function uninstallHooks({ cwd = process.cwd() } = {}) {
  const hook = path.join(hooksDir(cwd), 'pre-push');
  if (!existsSync(hook)) return { removed: false, restored: false, path: hook };
  if (!(await readFile(hook, 'utf8')).includes(HOOK_MARKER)) {
    throw new HookError(`${hook} was not installed by Warden; leaving it alone`);
  }
  await unlink(hook);
  const backup = `${hook}.warden-backup`;
  if (existsSync(backup)) {
    await rename(backup, hook);
    return { removed: true, restored: true, path: hook };
  }
  return { removed: true, restored: false, path: hook };
}
