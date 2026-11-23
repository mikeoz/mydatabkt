// LIVE TEST (run only as its own step: npm run test:live).
// The real relay (otn-relay.fly.dev) must refuse a second agent on an address
// that is already live. Uses a throwaway address, bkt://test/noclobber-<pid>,
// never a member's bucket. Rewritten in Session 1 to fail loudly.
const test = require('node:test');
const assert = require('node:assert');
const WebSocket = require('ws');
const RELAY = process.env.OTN_RELAY_URL || 'wss://otn-relay.fly.dev';
const ADDR = 'bkt://test/noclobber-' + process.pid;

function connect(tag) {
  return new Promise((resolve) => {
    const ws = new WebSocket(RELAY, { headers: { 'x-bkt-address': ADDR, 'x-entity-id': tag } });
    const st = { tag, registered: false, error: null, ws };
    ws.on('open', () => ws.send(JSON.stringify({ type: 'register', bkt_address: ADDR, entity_id: tag, manifest: [] })));
    ws.on('message', (d) => {
      const m = JSON.parse(d.toString());
      if (m.type === 'registered') { st.registered = true; resolve(st); }
      if (m.type === 'error') { st.error = m.message; resolve(st); }
    });
    ws.on('error', (e) => { st.error = 'wserr:' + e.message; resolve(st); });
    setTimeout(() => resolve(st), 4000);
  });
}

test('live relay: a second agent cannot take over a live address', async () => {
  const a1 = await connect('agent-1');
  const a2 = await connect('agent-2');
  const stillOpen = a1.ws.readyState === WebSocket.OPEN;
  try { a1.ws.close(); } catch (e) {}
  try { a2.ws.close(); } catch (e) {}
  assert.strictEqual(a1.registered, true, 'first agent registers (' + (a1.error || 'no error') + ')');
  assert.strictEqual(a2.registered, false, 'second agent refused');
  assert.strictEqual(a2.error, 'address already claimed by a live agent');
  assert.strictEqual(stillOpen, true, 'first agent still connected');
});
