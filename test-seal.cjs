// The sealed-file format (seal.cjs). Local only: no key from ~/.otn-keys, no network.
const test = require('node:test');
const assert = require('node:assert');
const crypto = require('crypto');
const seal = require('./seal.cjs');

const key = crypto.randomBytes(32);
const plain = Buffer.from('Cholesterol 182 mg/dL. A harmless test sentence.');

test('a sealed file opens to exactly the original bytes', () => {
  const text = seal.sealBuffer(plain, key, { type: 'text/plain' });
  const r = seal.openSealed(text, key);
  assert.ok(r.plain.equals(plain));
  assert.strictEqual(r.header.alg, 'A256KW');
  assert.strictEqual(r.header.enc, 'A256GCM');
});

test('the sealed bytes do not contain the original text', () => {
  const text = seal.sealBuffer(plain, key);
  assert.ok(!text.includes('Cholesterol'));
  assert.ok(!Buffer.from(text).includes(plain));
});

test('sealing the same file twice gives different bytes (fresh key and IV each time)', () => {
  assert.notStrictEqual(seal.sealBuffer(plain, key), seal.sealBuffer(plain, key));
});

test('a different bucket key cannot open it', () => {
  const text = seal.sealBuffer(plain, key);
  assert.throws(() => seal.openSealed(text, crypto.randomBytes(32)), (e) => e.code === 'E_KEY_MISMATCH');
});

test('a changed byte in the contents is detected', () => {
  const jwe = JSON.parse(seal.sealBuffer(plain, key));
  const c = Buffer.from(jwe.ciphertext.replace(/-/g, '+').replace(/_/g, '/'), 'base64');
  c[0] ^= 1;
  jwe.ciphertext = c.toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  assert.throws(() => seal.openSealed(JSON.stringify(jwe), key), (e) => e.code === 'E_TAMPERED');
});

test('a changed header is detected', () => {
  const jwe = JSON.parse(seal.sealBuffer(plain, key, { type: 'text/plain' }));
  const h = JSON.parse(Buffer.from(jwe.protected, 'base64').toString());
  h.cty = 'application/pdf';
  jwe.protected = Buffer.from(JSON.stringify(h)).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  assert.throws(() => seal.openSealed(JSON.stringify(jwe), key), (e) => e.code === 'E_TAMPERED');
});

test('something that is not a sealed file is refused', () => {
  assert.throws(() => seal.openSealed('hello', key), (e) => e.code === 'E_FORMAT');
  assert.throws(() => seal.openSealed('{"protected":"!!"}', key), (e) => e.code === 'E_FORMAT');
});

test('a bucket key of the wrong size is refused', () => {
  assert.throws(() => seal.sealBuffer(plain, Buffer.alloc(16)), (e) => e.code === 'E_KEY');
});

test('names stay visible: report.pdf <-> report.pdf.otnseal', () => {
  assert.strictEqual(seal.sealedName('Visa/2026-10.pdf'), 'Visa/2026-10.pdf.otnseal');
  assert.strictEqual(seal.plainName('Visa/2026-10.pdf.otnseal'), 'Visa/2026-10.pdf');
  assert.ok(seal.isSealedName('a.otnseal') && !seal.isSealedName('a.pdf'));
});
