// The sealed bucket end to end, on this computer only (Session 1 done-when):
// sealed on arrival, unreadable on disk, readable for a valid approval, refused
// without one or with a wrong one, locked without the key, relay writes sealed
// before the disk. Throwaway keys; the stand-in Consent Server on 127.0.0.1. Fails loudly.
const test = require('node:test');
const assert = require('node:assert');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const seal = require('./seal.cjs');
const { RelayConnection, LOCKED_MSG } = require('./agent.cjs');
const { startConsentStub, makeBucket, writeSettled, makeAgent, authorize } = require('./test-helpers.cjs');

const AUD = 'bkt://test/sealed';
const SAMPLE = 'A harmless sample file for the sealing test.';

async function setup(t, o) {
  o = o || {};
  const cs = await startConsentStub();
  const b = makeBucket();
  t.after(async () => { await cs.close(); b.cleanup(); });
  writeSettled(path.join(b.bucket, 'sample.txt'), SAMPLE);
  const key = crypto.randomBytes(32);
  const a = makeAgent(RelayConnection, { bktAddress: AUD, consentUrl: cs.url, bucketKey: o.locked ? undefined : key, holdingFolder: b.originals, folder: b.bucket });
  a.rc.reindex();
  return { cs, b, key, a };
}

test('a file is sealed on arrival; the original is moved out unchanged', async (t) => {
  const { b, key } = await setup(t);
  assert.deepStrictEqual(fs.readdirSync(b.bucket), ['sample.txt.otnseal']);
  const onDisk = fs.readFileSync(path.join(b.bucket, 'sample.txt.otnseal'), 'utf8');
  assert.ok(!onDisk.includes('harmless'), 'reading the bucket from disk shows no readable text');
  assert.strictEqual(seal.openSealed(onDisk, key).plain.toString(), SAMPLE);
  assert.strictEqual(fs.readFileSync(path.join(b.originals, 'sample.txt'), 'utf8'), SAMPLE);
});

test('files in folders are sealed in place, originals keep their folders', async (t) => {
  const { b, a } = await setup(t);
  writeSettled(path.join(b.bucket, 'moneybkt', 'Visa-Oct.csv'), 'date,amount');
  a.rc.reindex();
  assert.ok(fs.existsSync(path.join(b.bucket, 'moneybkt', 'Visa-Oct.csv.otnseal')));
  assert.ok(!fs.existsSync(path.join(b.bucket, 'moneybkt', 'Visa-Oct.csv')));
  assert.ok(fs.existsSync(path.join(b.originals, 'moneybkt', 'Visa-Oct.csv')));
  assert.ok(a.rc.manifest.some((f) => f.filename === 'moneybkt/Visa-Oct.csv'), 'listed under its own name');
});

test('a file still being written is left until it settles', async (t) => {
  const { b } = await setup(t);
  const cs2 = await startConsentStub();
  t.after(() => cs2.close());
  const a2 = makeAgent(RelayConnection, { bktAddress: AUD, consentUrl: cs2.url, bucketKey: crypto.randomBytes(32), holdingFolder: b.originals, folder: b.bucket, settleMs: 60000 });
  fs.writeFileSync(path.join(b.bucket, 'fresh.txt'), 'still copying');
  const r = a2.rc.sealPending();
  a2.rc.disconnect();
  assert.strictEqual(r.waiting, 1);
  assert.ok(fs.existsSync(path.join(b.bucket, 'fresh.txt')), 'not sealed or moved yet');
});

test('a valid approval gets the file back readable', async (t) => {
  const { cs, a } = await setup(t);
  const auth = await authorize(a.rc, cs.approval({ aud: AUD }).jwt);
  assert.strictEqual(auth.reply.status, 200);
  await a.rc.handleFileRequest({ request_id: 'f', session_token: auth.reply.session_token, file_id: a.rc.manifest[0].file_id });
  assert.strictEqual(a.last().status, 200);
  assert.strictEqual(Buffer.from(a.last().content_base64, 'base64').toString(), SAMPLE);
});

test('no approval, a forged one, or one for another bucket: refused, nothing served', async (t) => {
  const { cs, a } = await setup(t);
  const fid = a.rc.manifest[0].file_id;
  const none = await authorize(a.rc, null);
  assert.deepStrictEqual([none.reply.status, none.minted], [403, false]);
  const forged = await authorize(a.rc, cs.approval({ aud: AUD, signer: crypto.generateKeyPairSync('ed25519').privateKey }).jwt);
  assert.deepStrictEqual([forged.reply.status, forged.minted], [403, false]);
  const other = await authorize(a.rc, cs.approval({ aud: 'bkt://someone/else' }).jwt);
  assert.deepStrictEqual([other.reply.status, other.minted], [403, false]);
  await a.rc.handleFileRequest({ request_id: 'f', session_token: 'made-up', file_id: fid });
  assert.strictEqual(a.last().status, 403);
  assert.ok(!('content_base64' in a.last()));
});

test('without the bucket key the bucket is locked and refuses everything', async (t) => {
  const { cs, a } = await setup(t, { locked: true });
  const auth = await authorize(a.rc, cs.approval({ aud: AUD }).jwt);
  assert.deepStrictEqual([auth.reply.status, auth.reply.error, auth.minted], [423, LOCKED_MSG, false]);
  a.rc._sessionTokens.set('t', { decision_id: 'x', scope: { actions: ['read', 'write'], file_ids: null }, expires: new Date(Date.now() + 60000).toISOString() });
  await a.rc.handleManifestRequest({ request_id: 'm', session_token: 't' });
  assert.deepStrictEqual([a.last().status, a.last().error], [423, LOCKED_MSG]);
  await a.rc.handleFileRequest({ request_id: 'f', session_token: 't', file_id: 'anything' });
  assert.deepStrictEqual([a.last().status, a.last().error], [423, LOCKED_MSG]);
  await a.rc.handleWriteRequest({ request_id: 'w', session_token: 't', file_path: 'x.txt', content: 'x' });
  assert.deepStrictEqual([a.last().status, a.last().error], [423, LOCKED_MSG]);
});

test('a file sealed with another key is not served', async (t) => {
  const { cs, b, a } = await setup(t);
  fs.writeFileSync(path.join(b.bucket, 'other.txt.otnseal'), seal.sealBuffer(Buffer.from('other'), crypto.randomBytes(32)));
  a.rc.reindex();
  const fid = a.rc.manifest.find((f) => f.filename === 'other.txt').file_id;
  const auth = await authorize(a.rc, cs.approval({ aud: AUD }).jwt);
  await a.rc.handleFileRequest({ request_id: 'f', session_token: auth.reply.session_token, file_id: fid });
  assert.strictEqual(a.last().status, 500);
  assert.match(a.last().error, /Nothing was served/);
  assert.ok(!('content_base64' in a.last()));
});

test('a file written through the relay is sealed before it touches the disk', async (t) => {
  const { cs, b, key, a } = await setup(t);
  const tok = (await authorize(a.rc, cs.approval({ aud: AUD, scope: { actions: ['write'], file_ids: null } }).jwt)).reply.session_token;
  await a.rc.handleWriteRequest({ request_id: 'w', session_token: tok, file_path: 'chats/My question.md', content: 'Saved conversation text' });
  assert.strictEqual(a.last().status, 200);
  assert.ok(!fs.existsSync(path.join(b.bucket, 'chats', 'My question.md')), 'no readable copy on disk');
  const onDisk = fs.readFileSync(path.join(b.bucket, 'chats', 'My question.md.otnseal'), 'utf8');
  assert.ok(!onDisk.includes('Saved conversation'));
  assert.strictEqual(seal.openSealed(onDisk, key).plain.toString(), 'Saved conversation text');
  assert.deepStrictEqual(fs.readdirSync(b.originals), ['sample.txt'], 'nothing extra in the originals folder');
  await a.rc.handleWriteRequest({ request_id: 'w2', session_token: tok, file_path: 'sneaky.otnseal', content: 'x' });
  assert.strictEqual(a.last().status, 400);
});

test('the originals folder may not be inside the bucket', () => {
  const b = makeBucket();
  try {
    assert.throws(() => new RelayConnection({ bucketKey: crypto.randomBytes(32), holdingFolder: path.join(b.bucket, 'orig') }, [], b.bucket), /outside the bucket/);
  } finally { b.cleanup(); }
});
