#!/usr/bin/env node
/**
 * bktseal-try.cjs — FOUNDER's hands-on sealing test (Sealed Data Bucket, Session 1).
 * Runs the branch's agent against ONE test folder only. Never connects to the
 * relay, never touches bkt://mike0z, never uses a production key.
 *
 *   node bktseal-try.cjs setup          make ~/opnli/bktseal-test with one harmless sample file
 *   node bktseal-try.cjs seal           run the agent once on that folder: seal what is there
 *   node bktseal-try.cjs read-approved  ask for the file WITH a valid test approval
 *   node bktseal-try.cjs read-refused   ask with no approval, a forged one, one for another bucket
 *
 * The test bucket key is a THROWAWAY key kept beside the test folder so the
 * steps can run one at a time. Keeping a key beside the files would defeat
 * sealing in real use; it is acceptable here only because nothing real is in
 * this folder. Approvals are signed by a throwaway key made fresh each run and
 * checked by a stand-in Consent Server on 127.0.0.1.
 */
const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');

const BASE = process.env.BKTSEAL_TRY_DIR || path.join(os.homedir(), 'opnli', 'bktseal-test');
const BUCKET = path.join(BASE, 'bucket');
const ORIGINALS = path.join(BASE, 'originals');
const KEYFILE = path.join(BASE, 'TEST-ONLY-throwaway-bucket-key');
const AUD = 'bkt://test/bktseal-try';
const SAMPLE = 'This is a harmless sample file for the sealing test.\n';

function key() {
  if (!fs.existsSync(KEYFILE)) { console.log('No test key yet. Run: node bktseal-try.cjs setup'); process.exit(1); }
  return Buffer.from(fs.readFileSync(KEYFILE, 'utf8').trim(), 'hex');
}

function listing() {
  console.log('In the bucket folder (' + BUCKET + '):');
  for (const n of fs.readdirSync(BUCKET)) console.log('  ' + n);
  console.log('In the originals folder (' + ORIGINALS + '):');
  const o = fs.readdirSync(ORIGINALS);
  if (!o.length) console.log('  (empty)');
  for (const n of o) console.log('  ' + n);
}

async function agentWithStub() {
  const { RelayConnection } = require('./agent.cjs');
  const { startConsentStub, makeAgent } = require('./test-helpers.cjs');
  const cs = await startConsentStub();
  const a = makeAgent(RelayConnection, { bktAddress: AUD, consentUrl: cs.url, bucketKey: key(), holdingFolder: ORIGINALS, folder: BUCKET });
  a.rc.manifest = require('./agent.cjs').buildManifest(BUCKET, { sealed: true });
  return { cs, a };
}

async function main() {
  const cmd = process.argv[2];
  if (cmd === 'setup') {
    if (fs.existsSync(BASE)) { console.log('The test folder already exists: ' + BASE + '\nNothing was changed.'); listing(); return; }
    fs.mkdirSync(BUCKET, { recursive: true });
    fs.mkdirSync(ORIGINALS, { recursive: true });
    fs.writeFileSync(path.join(BUCKET, 'sample.txt'), SAMPLE);
    const past = new Date(Date.now() - 60000);
    fs.utimesSync(path.join(BUCKET, 'sample.txt'), past, past);
    fs.writeFileSync(KEYFILE, crypto.randomBytes(32).toString('hex') + '\n', { mode: 0o600 });
    console.log('Made the test folder, one sample file, and a throwaway TEST key (not shown).');
    listing();
    return;
  }
  if (cmd === 'seal') {
    const { RelayConnection } = require('./agent.cjs');
    const rc = new RelayConnection({ bktAddress: AUD, entityId: 'test', bucketKey: key(), holdingFolder: ORIGINALS, settleMs: 0 }, [], BUCKET);
    rc.send = () => {};
    const r = rc.sealPending();
    rc.disconnect();
    console.log('Sealed ' + r.sealed + ' file(s); ' + r.failed + ' failed; ' + r.waiting + ' still settling.');
    listing();
    return;
  }
  if (cmd === 'read-approved') {
    const { cs, a } = await agentWithStub();
    const { authorize } = require('./test-helpers.cjs');
    try {
      const entry = a.rc.manifest.find((f) => f.filename === 'sample.txt');
      if (!entry) { console.log('sample.txt is not sealed yet. Run: node bktseal-try.cjs seal'); return; }
      const auth = await authorize(a.rc, cs.approval({ aud: AUD, scope: { actions: ['read'], file_ids: [entry.file_id] } }).jwt);
      console.log('Approval: ' + (auth.reply.status === 200 ? 'accepted' : 'REFUSED (' + auth.reply.error + ')'));
      await a.rc.handleFileRequest({ request_id: 'try', session_token: auth.reply.session_token, file_id: entry.file_id });
      const r = a.last();
      if (r.status === 200) console.log('Served, readable. The file says:\n  ' + Buffer.from(r.content_base64, 'base64').toString().trim());
      else console.log('NOT served: ' + r.status + ' ' + r.error);
    } finally { await cs.close(); }
    return;
  }
  if (cmd === 'read-refused') {
    const { cs, a } = await agentWithStub();
    const { authorize } = require('./test-helpers.cjs');
    try {
      const entry = a.rc.manifest.find((f) => f.filename === 'sample.txt');
      if (!entry) { console.log('sample.txt is not sealed yet. Run: node bktseal-try.cjs seal'); return; }
      await a.rc.handleFileRequest({ request_id: 'try', session_token: 'no-approval', file_id: entry.file_id });
      console.log('1. No approval:               ' + (a.last().status === 200 ? 'SERVED (wrong!)' : 'refused (' + a.last().error + ')'));
      const forged = await authorize(a.rc, cs.approval({ aud: AUD, signer: crypto.generateKeyPairSync('ed25519').privateKey }).jwt);
      console.log('2. Forged approval:           ' + (forged.minted ? 'ACCEPTED (wrong!)' : 'refused (' + forged.reply.error + ')'));
      const other = await authorize(a.rc, cs.approval({ aud: 'bkt://someone/else' }).jwt);
      console.log('3. Approval for another bucket: ' + (other.minted ? 'ACCEPTED (wrong!)' : 'refused (' + other.reply.error + ')'));
    } finally { await cs.close(); }
    return;
  }
  console.log('Usage: node bktseal-try.cjs setup | seal | read-approved | read-refused');
}

main().catch((e) => { console.error('Error: ' + e.message); process.exit(1); });
