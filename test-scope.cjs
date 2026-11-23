// An approval for one file cannot be used to read another; a write-only approval
// cannot read. Rewritten in Session 1 (the August version read answers before they
// arrived and crashed at its first check). Sealed bucket, throwaway keys, no network
// except the stand-in on 127.0.0.1. Fails loudly.
const test = require('node:test');
const assert = require('node:assert');
const crypto = require('crypto');
const path = require('path');
const { RelayConnection } = require('./agent.cjs');
const { startConsentStub, makeBucket, writeSettled, makeAgent, authorize } = require('./test-helpers.cjs');

const AUD = 'bkt://test/scope';

test('scope is enforced on a sealed bucket', async (t) => {
  const cs = await startConsentStub();
  const b = makeBucket();
  t.after(async () => { await cs.close(); b.cleanup(); });
  writeSettled(path.join(b.bucket, 'a.txt'), 'file A');
  writeSettled(path.join(b.bucket, 'b.txt'), 'file B');
  const { rc, last } = makeAgent(RelayConnection, { bktAddress: AUD, consentUrl: cs.url, bucketKey: crypto.randomBytes(32), holdingFolder: b.originals, folder: b.bucket });
  rc.reindex();
  const idA = rc.manifest.find((f) => f.filename === 'a.txt').file_id;
  const idB = rc.manifest.find((f) => f.filename === 'b.txt').file_id;

  const bucketTok = (await authorize(rc, cs.approval({ aud: AUD }).jwt)).reply.session_token;
  const fileATok = (await authorize(rc, cs.approval({ aud: AUD, scope: { actions: ['read'], file_ids: [idA] } }).jwt)).reply.session_token;
  const writeTok = (await authorize(rc, cs.approval({ aud: AUD, scope: { actions: ['write'], file_ids: null } }).jwt)).reply.session_token;
  assert.ok(bucketTok && fileATok && writeTok, 'three approvals should each give a session');

  await rc.handleManifestRequest({ request_id: '1', session_token: bucketTok });
  assert.strictEqual(last().status, 200);
  assert.deepStrictEqual(last().manifest.map((f) => f.filename).sort(), ['a.txt', 'b.txt']);

  await rc.handleManifestRequest({ request_id: '2', session_token: writeTok });
  assert.deepStrictEqual([last().status, last().error], [403, 'Scope does not permit read']);

  await rc.handleFileRequest({ request_id: '3', session_token: fileATok, file_id: idA });
  assert.strictEqual(last().status, 200);
  assert.strictEqual(Buffer.from(last().content_base64, 'base64').toString(), 'file A');

  await rc.handleFileRequest({ request_id: '4', session_token: fileATok, file_id: idB });
  assert.deepStrictEqual([last().status, last().error], [403, 'File not in authorized scope']);

  await rc.handleFileRequest({ request_id: '5', session_token: bucketTok, file_id: idB });
  assert.strictEqual(last().status, 200);
  assert.strictEqual(Buffer.from(last().content_base64, 'base64').toString(), 'file B');
});
