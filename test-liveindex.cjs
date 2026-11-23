// Live index with sealing: a file added to the bucket is sealed once, its original
// moved out, the list updated and pushed; a deleted file leaves the list; the
// agent's own writes do not make it seal again and again.
// Rewritten in Session 1 (uses a temporary folder, not the MyDataBkt folder). Fails loudly.
const test = require('node:test');
const assert = require('node:assert');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { RelayConnection } = require('./agent.cjs');
const { makeBucket, writeSettled } = require('./test-helpers.cjs');

const wait = (ms) => new Promise((r) => setTimeout(r, ms));
async function until(fn, ms) { const end = Date.now() + ms; while (Date.now() < end) { if (fn()) return true; await wait(50); } return fn(); }

test('add, seal, list, delete; no sealing loop', async (t) => {
  const b = makeBucket();
  writeSettled(path.join(b.bucket, 'a.txt'), 'aaa');
  const rc = new RelayConnection({ bktAddress: 'bkt://test/liveindex', entityId: 'x', bucketKey: crypto.randomBytes(32), holdingFolder: b.originals, settleMs: 300 }, [], b.bucket);
  const pushes = [];
  rc.send = (o) => { if (o && o.type === 'register') pushes.push(o.manifest.map((f) => f.filename).sort().join(',')); };
  t.after(() => { rc.disconnect(); b.cleanup(); });
  rc.startWatching();

  assert.deepStrictEqual(fs.readdirSync(b.bucket), ['a.txt.otnseal'], 'a.txt is sealed at start');
  assert.deepStrictEqual(fs.readdirSync(b.originals), ['a.txt'], 'its original moved out of the bucket');
  assert.strictEqual(fs.readFileSync(path.join(b.originals, 'a.txt'), 'utf8'), 'aaa');

  fs.writeFileSync(path.join(b.bucket, 'b.txt'), 'bbb');
  assert.ok(await until(() => fs.existsSync(path.join(b.bucket, 'b.txt.otnseal')) && !fs.existsSync(path.join(b.bucket, 'b.txt')), 5000), 'b.txt sealed after it settled');
  assert.ok(await until(() => pushes[pushes.length - 1] === 'a.txt,b.txt', 3000), 'list a.txt,b.txt pushed');

  fs.unlinkSync(path.join(b.bucket, 'a.txt.otnseal'));
  assert.ok(await until(() => pushes[pushes.length - 1] === 'b.txt', 3000), 'list b.txt pushed after delete');

  const count = pushes.length;
  await wait(2000);
  assert.ok(pushes.length - count <= 1, 'no repeated re-sealing or re-pushing once quiet (got ' + (pushes.length - count) + ' more)');
  assert.deepStrictEqual(fs.readdirSync(b.originals).sort(), ['a.txt', 'b.txt'], 'each original moved out exactly once');
});
