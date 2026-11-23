// The signed approval is checked before anything is served (verify.cjs, unchanged).
// Rewritten in Session 1: a THROWAWAY signing key and a stand-in Consent Server on
// this computer. No production key, no call to consent.opn.li. Fails loudly.
const test = require('node:test');
const assert = require('node:assert');
const crypto = require('crypto');
const verify = require('./verify.cjs');
const { startConsentStub } = require('./test-helpers.cjs');

const AUD = 'bkt://test/proof';

test('approvals: genuine accepted; attacker-signed, wrong bucket, expired, junk refused', async (t) => {
  const cs = await startConsentStub();
  t.after(() => cs.close());
  const opts = { bktAddress: AUD, issuer: cs.url, consentUrl: cs.url };
  const now = Math.floor(Date.now() / 1000);
  const attacker = crypto.generateKeyPairSync('ed25519').privateKey;

  const good = await verify.verifyProof(cs.approval({ aud: AUD }).jwt, opts);
  assert.strictEqual(good.valid, true, 'genuine approval should be accepted');

  const forged = await verify.verifyProof(cs.approval({ aud: AUD, signer: attacker }).jwt, opts);
  assert.deepStrictEqual([forged.valid, forged.reason], [false, 'bad signature']);

  const wrong = await verify.verifyProof(cs.approval({ aud: 'bkt://someone/else' }).jwt, opts);
  assert.strictEqual(wrong.valid, false);
  assert.match(wrong.reason, /different bucket/);

  const expired = await verify.verifyProof(cs.approval({ aud: AUD, exp: now - 600 }).jwt, opts);
  assert.deepStrictEqual([expired.valid, expired.reason], [false, 'expired or no expiry']);

  const notAllowed = await verify.verifyProof(cs.approval({ aud: AUD, allowed: false }).jwt, opts);
  assert.deepStrictEqual([notAllowed.valid, notAllowed.reason], [false, 'decision not allowed']);

  const junk = await verify.verifyProof('x.y.z', opts);
  assert.strictEqual(junk.valid, false);
});
