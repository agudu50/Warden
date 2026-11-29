/**
 * Live updates for the dashboard: watch the served project and push
 * server-sent events when something that changes the results changes.
 *
 *   kind "source"   code, manifests, lockfiles, warden.config.json, .wardenignore
 *   kind "reports"  a new or rewritten audit report (warden check, pre-push, CI, deploy)
 *
 * One recursive fs.watch is shared by every connected dashboard; it starts with
 * the first subscriber and stops with the last. Bursts (a git checkout, a
 * formatter) are coalesced into one event. Where recursive watching isn't
 * available, the stream says {live: false} and the dashboard polls instead.
 */
import { watch } from 'node:fs';
import path from 'node:path';
import { classifyFile, SKIP_DIRS } from './scanner.js';
import { CONFIG_FILE, IGNORE_FILE } from './config.js';

export const DEBOUNCE_MS = 400;
const HEARTBEAT_MS = 25000;

/**
 * What a changed path means for the dashboard, or null to ignore it.
 * @param {string} rel  path relative to the project, any separator
 * @param {string} reportsRel  reports directory relative to the project (posix)
 */
export function classifyChange(rel, reportsRel) {
  const p = rel.split(path.sep).join('/').replace(/^\.\//, '');
  if (reportsRel && (p === reportsRel || p.startsWith(`${reportsRel}/`))) return p.endsWith('.json') ? 'reports' : null;
  const parts = p.split('/');
  if (parts.slice(0, -1).some((d) => SKIP_DIRS.has(d))) return null;
  const base = parts[parts.length - 1];
  if (base === CONFIG_FILE || base === IGNORE_FILE) return 'source';
  return classifyFile(p) ? 'source' : null;
}

/**
 * @param {{projectDir: string, reportsDir: () => Promise<string>, watchImpl?: typeof watch}} opts
 */
export function createEventHub({ projectDir, reportsDir, watchImpl = watch }) {
  const clients = new Set();
  let watcher = null;
  let live = null; // null until the first subscriber tries to start watching
  let heartbeat = null;
  let pending = new Set();
  let timer = null;
  let reportsRel = '';

  const write = (res, event, data) => res.write(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`);
  const broadcast = (event, data) => { for (const res of clients) write(res, event, data); };

  function flush() {
    timer = null;
    const kinds = [...pending].sort();
    pending = new Set();
    if (kinds.length) broadcast('change', { kinds, at: new Date().toISOString() });
  }

  async function start() {
    if (watcher || live === false) return;
    const dir = await reportsDir();
    reportsRel = path.relative(projectDir, dir).split(path.sep).join('/');
    try {
      watcher = watchImpl(projectDir, { recursive: true }, (_type, filename) => {
        if (!filename) return;
        const kind = classifyChange(String(filename), reportsRel);
        if (!kind) return;
        pending.add(kind);
        if (!timer) timer = setTimeout(flush, DEBOUNCE_MS);
      });
      watcher.on?.('error', () => {
        stop();
        live = false;
        broadcast('ready', { live: false });
      });
      live = true;
    } catch {
      live = false; // e.g. recursive watching unsupported on this platform
    }
    heartbeat = setInterval(() => { for (const res of clients) res.write(': keep-alive\n\n'); }, HEARTBEAT_MS);
    heartbeat.unref?.();
  }

  function stop() {
    watcher?.close();
    watcher = null;
    clearInterval(heartbeat);
    heartbeat = null;
    clearTimeout(timer);
    timer = null;
    pending = new Set();
    if (live) live = null;
  }

  return {
    /** Attach an SSE response; resolves once the client got its "ready" event. */
    async subscribe(req, res) {
      res.writeHead(200, {
        'content-type': 'text/event-stream; charset=utf-8',
        'cache-control': 'no-cache, no-transform',
        connection: 'keep-alive',
        'x-content-type-options': 'nosniff',
        'x-accel-buffering': 'no',
      });
      clients.add(res);
      req.on('close', () => {
        clients.delete(res);
        if (!clients.size) stop();
      });
      await start();
      write(res, 'ready', { live: Boolean(live) });
    },
    get size() {
      return clients.size;
    },
    close() {
      for (const res of clients) res.end();
      clients.clear();
      stop();
    },
  };
}
