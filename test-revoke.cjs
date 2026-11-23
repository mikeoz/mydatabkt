// Revocation, and revocation failing closed (FOUNDER, 22 Nov 2026).
// Rewritten in Session 1: the stand-in Consent Server on 127.0.0.1 answers, so both
// answers travel the real path; no call to consent.opn.li. Fails loudly.
const test = require('node:test');
const assert = require('node:assert');
const crypto = require('crypto');
const path = require('path');
const { RelayConnection, UNCONFIRMED_MSG } = require('./agent.cjs');
const { startConsentStub, makeBucket, writeSettled, makeAgent, authorize } = require('./test-helpers.cjs');

const AUD = 'bkt://test/revoke';

async function setup(t) {
  const cs = await startConsentStub();
  const b = makeBucket();
  t.after(async () => { await cs.close(); b.cleanup(); });
  writeSettled(path.join(b.bucket, 'note.txt'), 'hello');
  const a = makeAgent(RelayConnection, { bktAddress: AUD, consentUrl: cs.url, bucketKey: crypto.randomBytes(32), holdingFolder: b.originals, folder: b.bucket, revocationTimeoutMs: 400 });
  a.rc.reindex();
  const fid = a.rc.manifest[0].file_id;
  const ask = async (tok) => { await a.rc.handleFileRequest({ request_id: 'r', session_token: tok, file_id: fid }); return a.last(); };
  const session = async () => { const ap = cs.approval({ aud: AUD }); return { tok: (await authorize(a.rc, ap.jwt)).reply.session_token, jti: ap.jti }; };
  return { cs, a, ask, session };
}

test('not revoked: served', async (t) => {
  const { ask, session } = await setup(t);
  const s = await session();
  assert.strictEqual((await ask(s.tok)).status, 200);
});

test('revoked: refused, and the session is dropped', async (t) => {
  const { cs, a, ask, session } = await setup(t);
  const s = await session();
  cs.revoked.add(s.jti);
  const r = await ask(s.tok);
  assert.deepStrictEqual([r.status, r.error], [403, 'Consent revoked']);
  assert.strictEqual(a.rc.validateToken(s.tok), null);
});

for (const [label, mode] of [['Consent Server returns an error', 'error'], ['Consent Server too slow', 'slow'], ['Consent Server gives an unclear answer', 'junk']]) {
  test(label + ': refused (fails closed)', async (t) => {
    const { cs, ask, session } = await setup(t);
    const s = await session();
    cs.setMode(mode);
    const r = await ask(s.tok);
    assert.deepStrictEqual([r.status, r.error], [403, UNCONFIRMED_MSG]);
  });
}

test('Consent Server cannot be reached: refused (fails closed)', async (t) => {
  const { cs, ask, session } = await setup(t);
  const s = await session();
  await cs.close();
  const r = await ask(s.tok);
  assert.deepStrictEqual([r.status, r.error], [403, UNCONFIRMED_MSG]);
});

test('an approval with no decision ID cannot be checked: refused', async (t) => {
  const { a, ask } = await setup(t);
  a.rc._sessionTokens.set('no-id', { scope: { actions: ['read'], file_ids: null }, expires: new Date(Date.now() + 60000).toISOString() });
  const r = await ask('no-id');
  assert.deepStrictEqual([r.status, r.error], [403, UNCONFIRMED_MSG]);
});
