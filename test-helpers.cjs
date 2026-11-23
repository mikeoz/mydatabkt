/**
 * Shared test helpers (Sealed Data Bucket, Session 1).
 *
 * startConsentStub() runs a small stand-in for the Consent Server on this
 * computer (127.0.0.1 only). It makes a THROWAWAY Ed25519 signing key fresh
 * each run, publishes its public half at /v1/pubkey, and answers
 * /v1/decision-status/<id>. No test uses the production key in
 * ~/.otn-keys, and no test calls consent.opn.li.
 */
const http = require('http');
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');

function b64url(x) { return Buffer.from(x).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''); }

function mintJwt(privateKey, kid, claims) {
  const h = b64url(JSON.stringify({ alg: 'EdDSA', typ: 'JWT', kid }));
  const p = b64url(JSON.stringify(claims));
  const sig = crypto.sign(null, Buffer.from(h + '.' + p), privateKey);
  return h + '.' + p + '.' + b64url(sig);
}

async function startConsentStub() {
  const kp = crypto.generateKeyPairSync('ed25519');
  const pem = kp.publicKey.export({ type: 'spki', format: 'pem' });
  const kid = 'throwaway-test-' + crypto.createHash('sha256').update(pem).digest('hex').slice(0, 8);
  const revoked = new Set();
  let mode = 'up'; // 'up' | 'error' | 'slow' | 'junk'
  const server = http.createServer((req, res) => {
    if (req.url === '/v1/pubkey') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ kid, pem }));
    }
    if (req.url.indexOf('/v1/decision-status/') === 0) {
      const id = decodeURIComponent(req.url.slice('/v1/decision-status/'.length));
      if (mode === 'error') { res.writeHead(500); return res.end('{}'); }
      if (mode === 'junk') { res.writeHead(200, { 'Content-Type': 'application/json' }); return res.end('{"revoked":"maybe"}'); }
      const answer = () => { res.writeHead(200, { 'Content-Type': 'application/json' }); res.end(JSON.stringify({ decision_id: id, revoked: revoked.has(id) })); };
      if (mode === 'slow') return setTimeout(answer, 2000);
      return answer();
    }
    res.writeHead(404); res.end('{}');
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const url = 'http://127.0.0.1:' + server.address().port;
  let n = 0;
  return {
    url, kid, revoked,
    setMode(m) { mode = m; },
    close() { return new Promise((r) => { server.closeAllConnections && server.closeAllConnections(); server.close(() => r()); }); },
    // A signed approval for a bucket. Defaults: allowed, read, whole bucket, 5 minutes.
    approval(o) {
      o = o || {};
      const now = Math.floor(Date.now() / 1000);
      const jti = o.jti || ('test-decision-' + process.pid + '-' + (++n));
      const claims = {
        iss: o.iss || url, sub: 'test-member', aud: o.aud, jti,
        iat: now, exp: o.exp != null ? o.exp : now + 300,
        otn: { allowed: o.allowed !== false, agent_entity_id: 'test-agent', scope: o.scope || { actions: ['read'], file_ids: null }, audit_hash: 'test' },
      };
      return { jwt: mintJwt(o.signer || kp.privateKey, kid, claims), jti };
    },
  };
}

// A fresh folder pair under the system's temporary folder: the bucket, and
// the holding folder for originals (outside the bucket).
function makeBucket() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'bktseal-test-'));
  const bucket = path.join(root, 'bucket');
  const originals = path.join(root, 'originals');
  fs.mkdirSync(bucket); fs.mkdirSync(originals);
  return { root, bucket, originals, cleanup() { fs.rmSync(root, { recursive: true, force: true }); } };
}

// Write a file and make it look settled (older than the agent's settle time).
function writeSettled(full, data) {
  fs.mkdirSync(path.dirname(full), { recursive: true });
  fs.writeFileSync(full, data);
  const past = new Date(Date.now() - 60000);
  fs.utimesSync(full, past, past);
}

// An agent wired to an in-memory "relay": every message it sends is kept in out[].
function makeAgent(RelayConnection, o) {
  const rc = new RelayConnection({
    bktAddress: o.bktAddress, entityId: 'test', consentUrl: o.consentUrl, issuer: o.issuer || o.consentUrl,
    bucketKey: o.bucketKey, holdingFolder: o.holdingFolder, settleMs: o.settleMs == null ? 0 : o.settleMs,
    revocationTimeoutMs: o.revocationTimeoutMs || 500,
  }, [], o.folder);
  const out = [];
  rc.send = (m) => out.push(m);
  return { rc, out, last: () => out[out.length - 1] };
}

async function authorize(rc, jwt) {
  const before = rc._sessionTokens.size;
  let reply;
  const orig = rc.send;
  rc.send = (m) => { reply = m; orig(m); };
  await rc.handleAuthorize({ request_id: 'auth', consent_proof: jwt == null ? undefined : { proof: jwt } });
  rc.send = orig;
  return { reply, minted: rc._sessionTokens.size > before };
}

module.exports = { startConsentStub, makeBucket, writeSettled, makeAgent, authorize, mintJwt };
