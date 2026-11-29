/**
 * Live project updates from GET /api/events (server-sent events).
 * `onChange(kinds)` gets ['source'] when code changes and ['reports'] when a
 * new audit report lands. If the server can't watch the project, or the
 * stream keeps failing, this falls back to polling.
 */

export const POLL_REPORTS_MS = 15000;
export const POLL_SOURCE_MS = 60000;

/**
 * @param {(kinds: string[]) => void} onChange
 * @param {{onStatus?: (status: 'live'|'polling'|'connecting') => void, EventSourceImpl?: typeof EventSource}} [opts]
 * @returns {() => void} stop
 */
export function subscribeProject(onChange, { onStatus = () => {}, EventSourceImpl = globalThis.EventSource } = {}) {
  let es = null;
  let timers = [];
  let failures = 0;
  let stopped = false;

  const poll = () => {
    if (timers.length) return;
    onStatus('polling');
    timers = [
      setInterval(() => onChange(['reports']), POLL_REPORTS_MS),
      setInterval(() => onChange(['source']), POLL_SOURCE_MS),
    ];
  };

  if (!EventSourceImpl) {
    poll();
  } else {
    onStatus('connecting');
    es = new EventSourceImpl('/api/events');
    es.addEventListener('ready', (e) => {
      failures = 0;
      const { live } = JSON.parse(e.data);
      if (live) {
        timers.forEach(clearInterval);
        timers = [];
        onStatus('live');
      } else {
        es.close();
        poll();
      }
    });
    es.addEventListener('change', (e) => {
      const { kinds } = JSON.parse(e.data);
      if (!stopped) onChange(kinds);
    });
    es.addEventListener('error', () => {
      // EventSource reconnects by itself; after a few failures, poll as well.
      if (++failures >= 3 && !stopped) {
        es.close();
        poll();
      }
    });
  }

  return () => {
    stopped = true;
    es?.close();
    timers.forEach(clearInterval);
  };
}
