/**
 * MyDataBkt — Sealing (Sealed Data Bucket, Session 1; lane L2 People)
 *
 * A sealed file is a JSON Web Encryption object (IETF RFC 7516), flattened
 * JSON serialization, with:
 *   alg = A256KW   (the file's own key, wrapped with the bucket key; RFC 7518, RFC 3394)
 *   enc = A256GCM  (the file's contents; RFC 7518, NIST SP 800-38D)
 * Each file gets a fresh random 256-bit key. GCM detects any change to the
 * sealed bytes, so a tampered file refuses to open.
 *
 * The bucket key is 32 bytes held in memory only. This module never writes it
 * anywhere. Built on Node's own crypto; no outside package.
 *
 * On disk: "report.pdf" becomes "report.pdf.otnseal" in the same place
 * (names stay visible, FOUNDER's decision 1, 23 Nov 2026).
 */
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const SEAL_EXT = '.otnseal';
const FORMAT_VERSION = 1;
const KW_IV = Buffer.from('A6A6A6A6A6A6A6A6', 'hex'); // RFC 3394 default initial value

class SealError extends Error {
  constructor(code, message) { super(message); this.code = code; }
}

function b64u(buf) { return Buffer.from(buf).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''); }
function unb64u(s) {
  if (typeof s !== 'string' || !/^[A-Za-z0-9_-]*$/.test(s)) throw new SealError('E_FORMAT', 'not a sealed file');
  return Buffer.from(s.replace(/-/g, '+').replace(/_/g, '/'), 'base64');
}

function checkKey(bucketKey) {
  if (!Buffer.isBuffer(bucketKey) || bucketKey.length !== 32) throw new SealError('E_KEY', 'bucket key must be 32 bytes');
}

function wrapKey(bucketKey, cek) {
  const c = crypto.createCipheriv('id-aes256-wrap', bucketKey, KW_IV);
  return Buffer.concat([c.update(cek), c.final()]);
}
function unwrapKey(bucketKey, wrapped) {
  try {
    const d = crypto.createDecipheriv('id-aes256-wrap', bucketKey, KW_IV);
    return Buffer.concat([d.update(wrapped), d.final()]);
  } catch (e) { throw new SealError('E_KEY_MISMATCH', 'this file was sealed with a different key'); }
}

const { hkdfSync } = crypto;
/** Per-file content key: HKDF-SHA-256 over local random bytes (input), with the
 *  quantum number as the non-secret salt. No number -> empty salt == today's strength. */
function deriveFileKey(seedBytes) {
  const local = crypto.randomBytes(32);
  const salt = (Buffer.isBuffer(seedBytes) && seedBytes.length > 0) ? seedBytes : Buffer.alloc(0);
  const info = Buffer.from('otn/file-key/v1', 'utf8');
  const out = Buffer.from(hkdfSync('sha256', local, salt, info, 32));
  local.fill(0);
  return out;
}

/** Seal bytes. Returns the sealed file's text (UTF-8 JSON). */
function sealBuffer(plain, bucketKey, meta) {
  checkKey(bucketKey);
  const src = (meta && meta.seedSrc === 'anu') ? 'anu' : 'local';
  const header = { alg: 'A256KW', enc: 'A256GCM', otn: { v: FORMAT_VERSION, seed: { src } } };
  if (meta && meta.type) header.cty = String(meta.type);
  const protectedB64 = b64u(JSON.stringify(header));
  const cek = deriveFileKey(meta && meta.seedBytes);
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', cek, iv);
  cipher.setAAD(Buffer.from(protectedB64, 'ascii'));
  const ciphertext = Buffer.concat([cipher.update(plain), cipher.final()]);
  const tag = cipher.getAuthTag();
  const jwe = {
    protected: protectedB64,
    encrypted_key: b64u(wrapKey(bucketKey, cek)),
    iv: b64u(iv),
    ciphertext: b64u(ciphertext),
    tag: b64u(tag),
  };
  cek.fill(0);
  return JSON.stringify(jwe);
}

/** Open a sealed file's text. Returns { plain, header }. Throws SealError. */
function openSealed(text, bucketKey) {
  checkKey(bucketKey);
  let jwe;
  try { jwe = JSON.parse(Buffer.isBuffer(text) ? text.toString('utf8') : text); }
  catch (e) { throw new SealError('E_FORMAT', 'not a sealed file'); }
  if (!jwe || typeof jwe !== 'object') throw new SealError('E_FORMAT', 'not a sealed file');
  let header;
  try { header = JSON.parse(unb64u(jwe.protected).toString('utf8')); }
  catch (e) { if (e instanceof SealError) throw e; throw new SealError('E_FORMAT', 'not a sealed file'); }
  if (!header || header.alg !== 'A256KW' || header.enc !== 'A256GCM' || !header.otn || header.otn.v !== FORMAT_VERSION) {
    throw new SealError('E_FORMAT', 'unsupported seal');
  }
  const cek = unwrapKey(bucketKey, unb64u(jwe.encrypted_key));
  const iv = unb64u(jwe.iv);
  const tag = unb64u(jwe.tag);
  if (iv.length !== 12 || tag.length !== 16) throw new SealError('E_FORMAT', 'not a sealed file');
  try {
    const d = crypto.createDecipheriv('aes-256-gcm', cek, iv);
    d.setAAD(Buffer.from(jwe.protected, 'ascii'));
    d.setAuthTag(tag);
    const plain = Buffer.concat([d.update(unb64u(jwe.ciphertext)), d.final()]);
    return { plain, header };
  } catch (e) {
    throw new SealError('E_TAMPERED', 'this sealed file has been changed or damaged');
  } finally { cek.fill(0); }
}

function isSealedName(name) { return String(name).endsWith(SEAL_EXT); }
function plainName(name) { return isSealedName(name) ? String(name).slice(0, -SEAL_EXT.length) : String(name); }
function sealedName(name) { return String(name) + SEAL_EXT; }

/** Write a file by writing a hidden temporary file, then renaming it into place. */
function writeAtomic(fullPath, data) {
  const dir = path.dirname(fullPath);
  const tmp = path.join(dir, '.' + path.basename(fullPath) + '.' + process.pid + '.' + crypto.randomBytes(4).toString('hex') + '.tmp');
  fs.writeFileSync(tmp, data, { mode: 0o600 });
  try { fs.renameSync(tmp, fullPath); }
  catch (e) { try { fs.unlinkSync(tmp); } catch (e2) {} throw e; }
}

function sha256(buf) { return crypto.createHash('sha256').update(buf).digest('hex'); }

module.exports = { SEAL_EXT, SealError, sealBuffer, openSealed, isSealedName, plainName, sealedName, writeAtomic, sha256 };
