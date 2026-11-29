import { test } from 'node:test';
import assert from 'node:assert/strict';
import { subscribeProject } from '../src/lib/live.js';

class FakeES {
  static last = null;
  constructor(url) { this.url = url; this.handlers = {}; this.closed = false; FakeES.last = this; }
  addEventListener(ev, fn) { this.handlers[ev] = fn; }
  emit(ev, data) { this.handlers[ev]?.({ data: JSON.stringify(data) }); }
  close() { this.closed = true; }
}

test('live: forwards change kinds and reports status', () => {
  const statuses = [];
  const seen = [];
  const stop = subscribeProject((k) => seen.push(k), { onStatus: (s) => statuses.push(s), EventSourceImpl: FakeES });
  const es = FakeES.last;
  assert.equal(es.url, '/api/events');
  es.emit('ready', { live: true });
  es.emit('change', { kinds: ['reports', 'source'] });
  assert.deepEqual(seen, [['reports', 'source']]);
  assert.deepEqual(statuses, ['connecting', 'live']);
  stop();
  assert.equal(es.closed, true);
  es.emit('change', { kinds: ['source'] });
  assert.equal(seen.length, 1); // nothing after stop
});

test('live: falls back to polling when the server cannot watch, or the stream keeps failing', () => {
  const statuses = [];
  let stop = subscribeProject(() => {}, { onStatus: (s) => statuses.push(s), EventSourceImpl: FakeES });
  FakeES.last.emit('ready', { live: false });
  assert.equal(FakeES.last.closed, true);
  assert.equal(statuses.at(-1), 'polling');
  stop();

  statuses.length = 0;
  stop = subscribeProject(() => {}, { onStatus: (s) => statuses.push(s), EventSourceImpl: FakeES });
  for (let i = 0; i < 3; i++) FakeES.last.handlers.error();
  assert.equal(statuses.at(-1), 'polling');
  stop();
});
