import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, mkdir, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import http from 'node:http';
import { classifyChange } from '../src/watch.js';
import { createWardenServer } from '../src/server.js';

test('classifyChange: code and config are "source", reports are "reports", build output is ignored', () => {
  const R = '.warden/reports';
  assert.equal(classifyChange('programs/vault/src/lib.rs', R), 'source');
  assert.equal(classifyChange(path.join('app', 'client.ts'), R), 'source');
  assert.equal(classifyChange('package-lock.json', R), 'source');
  assert.equal(classifyChange('warden.config.json', R), 'source');
  assert.equal(classifyChange('.wardenignore', R), 'source');
  assert.equal(classifyChange('.warden/reports/2026-11-29T00-00-00-000Z-check.json', R), 'reports');
  assert.equal(classifyChange('.warden/reports/tmp.swp', R), null);
  assert.equal(classifyChange('node_modules/x/index.js', R), null);
  assert.equal(classifyChange('smart-contract/target/debug/build.rs', R), null);
  assert.equal(classifyChange('README.md', R), null);
});

/** Connect to /api/events and collect events until `until` returns true. */
function listen(port, until, timeoutMs = 8000) {
  return new Promise((resolve, reject) => {
    const events = [];
    const req = http.get({ host: '127.0.0.1', port, path: '/api/events', headers: { host: `127.0.0.1:${port}` } }, (res) => {
      assert.match(res.headers['content-type'], /text\/event-stream/);
      let buf = '';
      res.on('data', (d) => {
        buf += d;
        let i;
        while ((i = buf.indexOf('\n\n')) >= 0) {
          const block = buf.slice(0, i);
          buf = buf.slice(i + 2);
          const ev = /^event: (.+)$/m.exec(block)?.[1];
          const data = /^data: (.+)$/m.exec(block)?.[1];
          if (ev) events.push({ ev, data: JSON.parse(data) });
          if (until(events, req)) { req.destroy(); resolve(events); }
        }
      });
    });
    req.on('error', (e) => { if (e.code !== 'ECONNRESET') reject(e); });
    setTimeout(() => { req.destroy(); reject(new Error(`timed out; got ${JSON.stringify(events)}`)); }, timeoutMs);
  });
}

test('GET /api/events pushes "source" and "reports" changes from the project', async () => {
  const projectDir = await mkdtemp(path.join(tmpdir(), 'warden-watch-'));
  await mkdir(path.join(projectDir, 'programs/p/src'), { recursive: true });
  await mkdir(path.join(projectDir, '.warden/reports'), { recursive: true });
  const server = createWardenServer({ projectDir, clientDir: projectDir });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  try {
    const { port } = server.address();
    let wrote = false;
    const events = await listen(port, (evs) => {
      if (evs.length === 1 && !wrote) {
        wrote = true;
        // After "ready", change a source file and add a report.
        setTimeout(async () => {
          await writeFile(path.join(projectDir, 'programs/p/src/lib.rs'), 'fn a() {}\n');
          await writeFile(path.join(projectDir, '.warden/reports/r.json'), '{}');
          await writeFile(path.join(projectDir, 'notes.md'), 'ignored');
        }, 150);
      }
      const kinds = new Set(evs.filter((e) => e.ev === 'change').flatMap((e) => e.data.kinds));
      return kinds.has('source') && kinds.has('reports');
    });
    assert.deepEqual(events[0], { ev: 'ready', data: { live: true } });
    assert.ok(events.slice(1).every((e) => e.ev === 'change'));
  } finally {
    await new Promise((r) => server.close(r));
    await rm(projectDir, { recursive: true, force: true });
  }
});

test('without recursive watching the stream says live: false (the dashboard polls)', async () => {
  const projectDir = await mkdtemp(path.join(tmpdir(), 'warden-watch-'));
  const watchImpl = () => { throw Object.assign(new Error('unsupported'), { code: 'ERR_FEATURE_UNAVAILABLE_ON_PLATFORM' }); };
  const server = createWardenServer({ projectDir, clientDir: projectDir, watchImpl });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  try {
    const events = await listen(server.address().port, (evs) => evs.length >= 1);
    assert.deepEqual(events[0], { ev: 'ready', data: { live: false } });
  } finally {
    await new Promise((r) => server.close(r));
    await rm(projectDir, { recursive: true, force: true });
  }
});
