// "Connected" must mean connected (finding F-57): a relay that stops answering
// pings is dropped by the agent. Uses a WebSocket server on 127.0.0.1 only.
const test = require('node:test');
const assert = require('node:assert');
const { WebSocketServer } = require('ws');
const { RelayConnection } = require('./agent.cjs');

const wait = (ms) => new Promise((r) => setTimeout(r, ms));

async function relay(autoPong) {
  const wss = new WebSocketServer({ port: 0, host: '127.0.0.1', autoPong });
  wss.on('connection', (ws) => ws.on('message', (d) => { const m = JSON.parse(d.toString()); if (m.type === 'register') ws.send(JSON.stringify({ type: 'registered', bkt_address: m.bkt_address })); }));
  await new Promise((r) => wss.on('listening', r));
  return { url: 'ws://127.0.0.1:' + wss.address().port, close: () => new Promise((r) => { for (const c of wss.clients) c.terminate(); wss.close(() => r()); }) };
}

function agent(url) {
  const rc = new RelayConnection({ relay: url, bktAddress: 'bkt://test/liveness', entityId: 'x', pingIntervalMs: 100 }, [], __dirname);
  rc.shouldReconnect = false;
  return rc;
}

test('a relay that answers pings stays connected', async (t) => {
  const r = await relay(true);
  const rc = agent(r.url);
  t.after(async () => { rc.disconnect(); await r.close(); });
  rc.connect();
  await wait(800);
  assert.strictEqual(rc.ws.readyState, 1, 'still open after several pings');
});

test('a relay that stops answering is dropped within a few pings', async (t) => {
  const r = await relay(false);
  const rc = agent(r.url);
  t.after(async () => { rc.disconnect(); await r.close(); });
  rc.connect();
  await wait(200);
  assert.strictEqual(rc.ws.readyState, 1, 'connects first');
  await wait(800);
  assert.strictEqual(rc.ws.readyState, 3, 'closed after unanswered pings, so the app shows not connected');
});
