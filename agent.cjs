#!/usr/bin/env node
/**
 * Local Bucket Agent — OTN Build 16 (Helpful Phase B)
 *
 * A file-serving agent that runs on the NHB's machine. It:
 *   1. Indexes a designated folder into a manifest (filename, size, type).
 *   2. Connects outbound to the OTN relay service via WebSocket.
 *   3. Serves files when the relay routes an authorized request.
 *   4. Writes files when the relay routes an authorized write request.
 *   5. Extracts text from PDFs on the NHB's machine before sending,
 *      so the agent receives readable text (not opaque bytes).
 *
 * Build 16: added write-request handler for consent-gated file writes.
 *
 * Sealed Data Bucket, Session 1 (Nov 2026, lane L2 People):
 *   - Every file in the bucket is sealed (seal.cjs). "report.pdf" becomes
 *     "report.pdf.otnseal". A new plain file is sealed on arrival, checked, and
 *     its original moved OUT of the bucket to a holding folder (never deleted).
 *   - A sealed file is opened in memory only, and only after every approval
 *     check has passed. Files written through the relay are sealed before they
 *     touch the disk.
 *   - Without the bucket key the bucket is LOCKED and refuses everything.
 *     The key is held in memory only and is never written anywhere.
 *   - Revocation fails closed: no clear answer from the Consent Server means
 *     no file is served.
 *   - Liveness: a WebSocket ping every 30 s; two unanswered pings close the
 *     link, so "Connected" never shows for a link the relay has dropped.
 *
 * Usage:
 *   node local-bkt-agent.js --folder ~/Desktop/MyRecords --relay wss://otn-relay.fly.dev
 *
 * Shape note: this script becomes the core of the downloadable "MyDataBkt" app.
 */

const fs = require('fs');
const path = require('path');
const WebSocket = require('ws');
const crypto = require('crypto');
const os = require('os');
const verify = require('./verify.cjs');
const seal = require('./seal.cjs');

const LOCKED_MSG = 'This bucket is locked. Nothing was served. Unlock it with your Opnli passkey.';
const UNCONFIRMED_MSG = 'Could not confirm this approval is still valid. Nothing was served.';

let pdfParse = null;
try {
  pdfParse = require('pdf-parse');
} catch (e) {
  console.warn('Warning: pdf-parse not installed. PDF text extraction disabled. Run: npm install pdf-parse');
}

// --- Config from CLI args or environment ---
function parseArgs() {
  const args = process.argv.slice(2);
  const config = {
    folder: null,
    relay: process.env.OTN_RELAY_URL || 'wss://otn-relay.fly.dev',
    bktAddress: process.env.OTN_BKT_ADDRESS || 'bkt://mike0z/MedBucket',
    entityId: process.env.OTN_ENTITY_ID || 'e5eff3ee-63d0-415d-9103-f8900fb40d58',
    consentUrl: process.env.OTN_CONSENT_URL || 'https://consent.opn.li',
    issuer: process.env.OTN_CONSENT_ISSUER || 'https://consent.opn.li',
  };
  for (let i = 0; i < args.length; i++) {
    if ((args[i] === '--folder' || args[i] === '-f') && args[i + 1]) config.folder = args[++i];
    else if ((args[i] === '--relay' || args[i] === '-r') && args[i + 1]) config.relay = args[++i];
    else if ((args[i] === '--bkt' || args[i] === '-b') && args[i + 1]) config.bktAddress = args[++i];
    else if (args[i] === '--entity-id' && args[i + 1]) config.entityId = args[++i];
    else if (args[i] === '--help' || args[i] === '-h') {
      console.log('Usage: node local-bkt-agent.js --folder <path> [--relay <wss://...>] [--bkt <bkt://...>]');
      process.exit(0);
    }
  }
  if (!config.folder) { console.error('Error: --folder is required.'); process.exit(1); }
  if (config.folder.startsWith('~')) config.folder = path.join(require('os').homedir(), config.folder.slice(1));
  return config;
}

// --- Manifest: recursive index of the designated folder ---
const DOTFILE_RE = /(?:^|[\/])(?:\.[^/\\])/;
const MAX_MANIFEST_FILES = 5000;

function isDotfile(name) {
  return name.startsWith('.') || name.startsWith('._');
}

function mimeFor(name) { return MIME_TYPES[path.extname(name).toLowerCase()] || 'application/octet-stream'; }

// buildManifest(folder)            -> lists plain files (as before Session 1)
// buildManifest(folder, {sealed:true}) -> lists sealed files under their own names
//   ("report.pdf.otnseal" is listed as "report.pdf"); plain files waiting to be
//   sealed are not listed.
function buildManifest(folderPath, opts) {
  const sealedMode = !!(opts && opts.sealed);
  if (!fs.existsSync(folderPath)) { console.error('Error: folder not found: ' + folderPath); process.exit(1); }
  const manifest = [];
  function walk(dir, rel) {
    var entries;
    try { entries = fs.readdirSync(dir); } catch (e) { console.warn('Cannot read ' + dir + ': ' + e.message); return; }
    for (var i = 0; i < entries.length; i++) {
      var name = entries[i];
      if (isDotfile(name)) continue;
      var fullPath = path.join(dir, name);
      var relPath = rel ? rel + '/' + name : name;
      var stat;
      try { stat = fs.statSync(fullPath); } catch (e) { continue; }
      if (stat.isDirectory()) { walk(fullPath, relPath); continue; }
      if (!stat.isFile()) continue;
      if (manifest.length >= MAX_MANIFEST_FILES) return;
      var isSealed = seal.isSealedName(name);
      if (sealedMode && !isSealed) continue;
      var listed = isSealed ? seal.plainName(relPath) : relPath;
      var entry = {
        file_id: crypto.createHash('sha256').update(listed).digest('hex').slice(0, 16),
        filename: listed,
        size_bytes: stat.size,
        mime_type: mimeFor(listed),
        modified: stat.mtime.toISOString(),
      };
      if (sealedMode) { entry.sealed = true; entry.stored_as = relPath; }
      manifest.push(entry);
    }
  }

  walk(folderPath, '');
  if (manifest.length >= MAX_MANIFEST_FILES) {
    console.warn('Manifest capped at ' + MAX_MANIFEST_FILES + ' files. Some files may not appear.');
  }
  return manifest;
}

const MIME_TYPES = { '.pdf':'application/pdf', '.csv':'text/csv', '.json':'application/json', '.txt':'text/plain', '.jpg':'image/jpeg', '.jpeg':'image/jpeg', '.png':'image/png', '.doc':'application/msword', '.docx':'application/vnd.openxmlformats-officedocument.wordprocessingml.document', '.xls':'application/vnd.ms-excel', '.xlsx':'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet', '.md':'text/markdown', '.html':'text/html', '.htm':'text/html', '.mov':'video/quicktime', '.mp4':'video/mp4', '.zip':'application/zip' };

// --- PDF text extraction (runs on NHB's machine) ---
async function extractPdfText(buffer, label) {
  if (!pdfParse) return null;
  try {
    const data = await pdfParse(buffer);
    return data.text || null;
  } catch (err) {
    console.error('PDF text extraction failed for ' + label + ': ' + err.message);
    return null;
  }
}

// --- Path safety: ensure write targets stay inside the bucket folder ---
function isSafePath(filePath) {
  const normalized = path.normalize(filePath);
  if (path.isAbsolute(normalized)) return false;
  if (normalized.startsWith('..')) return false;
  if (normalized.includes('..'+path.sep)) return false;
  return true;
}

// A path that does not exist yet: "a.txt", then "a (2).txt", "a (3).txt"...
function uniquePath(p) {
  if (!fs.existsSync(p)) return p;
  const ext = path.extname(p), base = p.slice(0, p.length - ext.length);
  for (let n = 2; ; n++) { const c = base + ' (' + n + ')' + ext; if (!fs.existsSync(c)) return c; }
}

// --- Relay connection: outbound WebSocket ---
class RelayConnection {
  constructor(config, manifest, folderPath) {
    this.config = config;
    this.manifest = manifest;
    this.folderPath = folderPath;
    this.ws = null;
    this.reconnectDelay = 2000;
    this.maxReconnectDelay = 30000;
    this.shouldReconnect = true;
    this._sessionTokens = new Map();
    // Session 1 (sealing). The bucket key is held in memory only.
    this.bucketKey = config.bucketKey || null;
    if (this.bucketKey && (!Buffer.isBuffer(this.bucketKey) || this.bucketKey.length !== 32)) throw new Error('bucket key must be 32 bytes');
    this.holdingFolder = path.resolve(config.holdingFolder || path.join(os.homedir(), 'Downloads', 'MyDataBkt originals'));
    if (this.bucketKey) {
      const relHold = path.relative(path.resolve(folderPath), this.holdingFolder);
      if (relHold === '' || (!relHold.startsWith('..') && !path.isAbsolute(relHold))) throw new Error('the originals folder must be outside the bucket');
    }
    this.settleMs = config.settleMs == null ? 1500 : config.settleMs;
    this.pingIntervalMs = config.pingIntervalMs || 30000;
    this.revocationTimeoutMs = config.revocationTimeoutMs || 5000;
    this._missedPongs = 0;
    this._heartbeat = null;
  }

  isLocked() { return !this.bucketKey; }

  refuseIfLocked(type, request_id) {
    if (!this.isLocked()) return false;
    this.send({ type, request_id, error: LOCKED_MSG, status: 423 });
    return true;
  }

  // Revocation fails closed: anything but a clear "not revoked" refuses.
  async refuseIfRevoked(session, token, type, request_id) {
    const rv = await this.checkRevoked(session.decision_id);
    if (rv === false) return false;
    if (rv === true) this._sessionTokens.delete(token);
    this.send({ type, request_id, error: rv === true ? 'Consent revoked' : UNCONFIRMED_MSG, status: 403 });
    return true;
  }

  connect() {
    console.log('Connecting to relay: ' + this.config.relay);
    this.ws = new WebSocket(this.config.relay, {
      headers: { 'x-bkt-address': this.config.bktAddress, 'x-entity-id': this.config.entityId },
    });
    const ws = this.ws;
    this.ws.on('open', () => {
      console.log('Connected to relay.');
      this.reconnectDelay = 2000;
      this.startHeartbeat(ws);
      this.send({ type: 'register', bkt_address: this.config.bktAddress, entity_id: this.config.entityId, manifest: this.manifest });
    });
    this.ws.on('message', (data) => {
      let msg; try { msg = JSON.parse(data.toString()); } catch { console.error('Invalid message from relay'); return; }
      this.handleMessage(msg);
    });
    this.ws.on('pong', () => { if (this.ws === ws) this._missedPongs = 0; });
    this.ws.on('close', (code, reason) => {
      if (this.ws === ws) this.stopHeartbeat();
      console.log('Relay connection closed: ' + code + ' ' + reason);
      if (this.shouldReconnect) this.scheduleReconnect();
    });
    this.ws.on('error', (err) => { console.error('Relay error: ' + err.message); });
  }

  // Liveness: ping the relay; two unanswered pings close the link, so the
  // app's "Connected" reflects a link that is really alive (finding F-57).
  startHeartbeat(ws) {
    this.stopHeartbeat();
    this._missedPongs = 0;
    this._heartbeat = setInterval(() => {
      if (ws.readyState !== WebSocket.OPEN) return;
      if (this._missedPongs >= 2) {
        console.log('Relay did not answer two pings; closing the link and reconnecting.');
        this.stopHeartbeat();
        try { ws.terminate(); } catch (e) {}
        return;
      }
      this._missedPongs++;
      try { ws.ping(); } catch (e) {}
    }, this.pingIntervalMs);
  }

  stopHeartbeat() { if (this._heartbeat) { clearInterval(this._heartbeat); this._heartbeat = null; } }

  send(obj) { if (this.ws && this.ws.readyState === WebSocket.OPEN) this.ws.send(JSON.stringify(obj)); }

  scheduleReconnect() {
    console.log('Reconnecting in ' + (this.reconnectDelay / 1000) + 's...');
    setTimeout(() => this.connect(), this.reconnectDelay);
    this.reconnectDelay = Math.min(this.reconnectDelay * 2, this.maxReconnectDelay);
  }

  handleMessage(msg) {
    switch (msg.type) {
      case 'registered': console.log('Registered with relay as ' + (msg.bkt_address || this.config.bktAddress)); break;
      case 'agent-authorize': this.handleAuthorize(msg); break;
      case 'manifest-request': this.handleManifestRequest(msg); break;
      case 'file-request': this.handleFileRequest(msg); break;
      case 'write-request': this.handleWriteRequest(msg); break;
      case 'ping': this.send({ type: 'pong', request_id: msg.request_id }); break;
      case 'error': console.error('Relay error: ' + msg.message); break;
      default: console.log('Unknown message type: ' + msg.type);
    }
  }

  async handleAuthorize(msg) {
    const { request_id, consent_proof, card_set } = msg;
    if (this.refuseIfLocked('agent-authorize-response', request_id)) return;
    const proofJwt = consent_proof && consent_proof.proof;
    const vr = await verify.verifyProof(proofJwt, {
      bktAddress: this.config.bktAddress,
      issuer: this.config.issuer,
      consentUrl: this.config.consentUrl,
    });
    if (!vr.valid) {
      console.log('REFUSED authorize: ' + vr.reason);
      this.send({ type: 'agent-authorize-response', request_id, error: 'Consent proof rejected: ' + vr.reason, status: 403 });
      return;
    }
    const claims = vr.claims;
    const scope = (claims.otn && claims.otn.scope) || { actions: ['read'], file_ids: null };
    const sessionToken = crypto.randomBytes(32).toString('hex');
    const expiresAt = new Date(claims.exp * 1000).toISOString();
    this._sessionTokens.set(sessionToken, {
      decision_id: claims.jti,
      audit_hash: claims.otn && claims.otn.audit_hash,
      bkt_address: claims.aud,
      scope: scope,
      card_set: card_set,
      created: new Date().toISOString(),
      expires: expiresAt,
    });
    console.log('Authorized (verified proof): decision=' + claims.jti + ', token=' + sessionToken.slice(0, 8) + '..., expires=' + expiresAt);
    this.send({ type: 'agent-authorize-response', request_id, session_token: sessionToken, expires_at: expiresAt, allowed_ops: scope.actions || ['read'], status: 200 });
  }

  async handleManifestRequest(msg) {
    const { request_id, session_token } = msg;
    if (this.refuseIfLocked('manifest-response', request_id)) return;
    const session = this.validateToken(session_token);
    if (!session) { this.send({ type: 'manifest-response', request_id, error: 'Invalid or expired token', status: 403 }); return; }
    const actions = (session.scope && session.scope.actions) || [];
    if (!actions.includes('read')) { this.send({ type: 'manifest-response', request_id, error: 'Scope does not permit read', status: 403 }); return; }
    if (await this.refuseIfRevoked(session, session_token, 'manifest-response', request_id)) return;
    console.log('Serving manifest: ' + this.manifest.length + ' files');
    this.send({ type: 'manifest-response', request_id, manifest: this.manifest, bkt_address: this.config.bktAddress, status: 200 });
  }

  async handleFileRequest(msg) {
    const { request_id, session_token, file_id } = msg;
    if (this.refuseIfLocked('file-response', request_id)) return;
    const session = this.validateToken(session_token);
    if (!session) { this.send({ type: 'file-response', request_id, error: 'Invalid or expired token', status: 403 }); return; }
    const actions = (session.scope && session.scope.actions) || [];
    if (!actions.includes('read')) { this.send({ type: 'file-response', request_id, error: 'Scope does not permit read', status: 403 }); return; }
    const scopedFiles = session.scope && session.scope.file_ids;
    if (Array.isArray(scopedFiles) && !scopedFiles.includes(file_id)) { this.send({ type: 'file-response', request_id, error: 'File not in authorized scope', status: 403 }); return; }
    if (await this.refuseIfRevoked(session, session_token, 'file-response', request_id)) return;
    const entry = this.manifest.find(f => f.file_id === file_id || f.filename === file_id);
    if (!entry) { this.send({ type: 'file-response', request_id, error: 'File not found', status: 404 }); return; }
    if (!entry.sealed) { this.send({ type: 'file-response', request_id, error: 'File is not sealed yet. Nothing was served.', status: 409 }); return; }
    let content;
    try {
      // Every check has passed: open this one sealed file, in memory only.
      content = seal.openSealed(fs.readFileSync(path.join(this.folderPath, entry.stored_as)), this.bucketKey).plain;
    } catch (err) {
      console.error('Could not open sealed file ' + entry.filename + ': ' + err.message);
      this.send({ type: 'file-response', request_id, error: 'This file could not be opened (' + err.message + '). Nothing was served.', status: 500 });
      return;
    }
    try {
      // Extract text from PDFs on the NHB's machine
      let contentText = null;
      if (entry.mime_type === 'application/pdf') {
        contentText = await extractPdfText(content, entry.filename);
        if (contentText) {
          console.log('Serving file: ' + entry.filename + ' (' + entry.size_bytes + ' bytes, text extracted: ' + contentText.length + ' chars)');
        } else {
          console.log('Serving file: ' + entry.filename + ' (' + entry.size_bytes + ' bytes, text extraction failed — sending base64)');
        }
      } else {
        console.log('Serving file: ' + entry.filename + ' (' + entry.size_bytes + ' bytes)');
      }

      const response = {
        type: 'file-response',
        request_id,
        file_id,
        filename: entry.filename,
        mime_type: entry.mime_type,
        size_bytes: entry.size_bytes,
        status: 200,
      };

      // Send extracted text if available; always include base64 as fallback
      if (contentText) {
        response.content_text = contentText;
      }
      response.content_base64 = content.toString('base64');

      this.send(response);
    } catch (err) {
      console.error('Error reading file: ' + err.message);
      this.send({ type: 'file-response', request_id, error: 'File read error', status: 500 });
    }
  }

  async handleWriteRequest(msg) {
    const { request_id, session_token, file_path, content } = msg;
    if (this.refuseIfLocked('write-response', request_id)) return;
    const session = this.validateToken(session_token);
    if (!session) { this.send({ type: 'write-response', request_id, error: 'Invalid or expired token', status: 403 }); return; }
    const actions = (session.scope && session.scope.actions) || [];
    if (!actions.includes('write')) { this.send({ type: 'write-response', request_id, error: 'Scope does not permit write', status: 403 }); return; }
    if (await this.refuseIfRevoked(session, session_token, 'write-response', request_id)) return;
    if (!file_path || typeof content !== 'string') { this.send({ type: 'write-response', request_id, error: 'file_path and content required', status: 400 }); return; }
    if (!isSafePath(file_path) || seal.isSealedName(file_path) || isDotfile(path.basename(file_path))) { this.send({ type: 'write-response', request_id, error: 'Invalid file path', status: 400 }); return; }
    try {
      // Sealed in memory before it touches the disk.
      const fullPath = path.join(this.folderPath, seal.sealedName(file_path));
      const dir = path.dirname(fullPath);
      if (!fs.existsSync(dir)) { fs.mkdirSync(dir, { recursive: true }); }
      seal.writeAtomic(fullPath, seal.sealBuffer(Buffer.from(content, 'utf8'), this.bucketKey, { type: mimeFor(file_path) }));
      console.log('Wrote file: ' + file_path + ' (' + content.length + ' chars)');
      this.reindex();
      this.send({ type: 'write-response', request_id, file_path: file_path, size_bytes: Buffer.byteLength(content, 'utf8'), status: 200 });
    } catch (err) {
      console.error('Error writing file: ' + err.message);
      this.send({ type: 'write-response', request_id, error: 'File write error: ' + err.message, status: 500 });
    }
  }

  validateToken(token) {
    const session = this._sessionTokens.get(token);
    if (!session) return null;
    if (new Date(session.expires) < new Date()) { this._sessionTokens.delete(token); return null; }
    return session;
  }

  // Returns true (revoked), false (clearly not revoked) or 'unknown'.
  // 'unknown' (no decision ID, no answer within the time limit, an error, an
  // unexpected answer) is treated as a refusal by refuseIfRevoked.
  async checkRevoked(decisionId) {
    if (!decisionId) return 'unknown';
    const now = Date.now();
    if (!this._revocationCache) this._revocationCache = new Map();
    const cached = this._revocationCache.get(decisionId);
    if (cached && (now - cached.ts) < 5000) return cached.revoked;
    try {
      let base = String(this.config.consentUrl || '');
      if (!base) return 'unknown';
      if (base.charAt(base.length - 1) === '/') base = base.slice(0, -1);
      const res = await fetch(base + '/v1/decision-status/' + encodeURIComponent(decisionId), { signal: AbortSignal.timeout(this.revocationTimeoutMs) });
      if (!res.ok) return 'unknown';
      const j = await res.json();
      if (typeof j.revoked !== 'boolean') return 'unknown';
      this._revocationCache.set(decisionId, { revoked: j.revoked, ts: now });
      return j.revoked;
    } catch (e) { return 'unknown'; }
  }

  // Seal every plain file in the bucket that has stopped changing.
  // For each: seal, check the sealed copy opens to the same bytes, then MOVE
  // the original out of the bucket to the holding folder. Never deletes it.
  sealPending() {
    if (this.isLocked()) return { sealed: 0, waiting: 0, failed: 0 };
    const result = { sealed: 0, waiting: 0, failed: 0 };
    const self = this;
    function walk(dir, rel) {
      let entries;
      try { entries = fs.readdirSync(dir); } catch (e) { return; }
      for (const name of entries) {
        if (isDotfile(name)) continue;
        const full = path.join(dir, name);
        const relPath = rel ? rel + '/' + name : name;
        let st;
        try { st = fs.statSync(full); } catch (e) { continue; }
        if (st.isDirectory()) { walk(full, relPath); continue; }
        if (!st.isFile() || seal.isSealedName(name)) continue;
        if (Date.now() - st.mtimeMs < self.settleMs) { result.waiting++; continue; }
        try { self.sealOne(full, relPath, st); result.sealed++; }
        catch (e) { result.failed++; console.error('Could not seal ' + relPath + ' (the original was left where it is): ' + e.message); }
      }
    }
    walk(this.folderPath, '');
    if (result.waiting > 0) {
      if (this._sealRetry) clearTimeout(this._sealRetry);
      this._sealRetry = setTimeout(() => { this._sealRetry = null; this.reindex(); }, this.settleMs + 100);
    }
    return result;
  }

  sealOne(full, relPath, st) {
    const plain = fs.readFileSync(full);
    const digest = seal.sha256(plain);
    const text = seal.sealBuffer(plain, this.bucketKey, { type: mimeFor(relPath) });
    if (seal.sha256(seal.openSealed(text, this.bucketKey).plain) !== digest) throw new Error('check in memory failed');
    const sealedFull = full + seal.SEAL_EXT;
    seal.writeAtomic(sealedFull, text);
    if (seal.sha256(seal.openSealed(fs.readFileSync(sealedFull), this.bucketKey).plain) !== digest) throw new Error('check on disk failed');
    const now = fs.statSync(full);
    if (now.size !== st.size || now.mtimeMs !== st.mtimeMs) throw new Error('the file changed while it was being sealed; it will be sealed again');
    const dest = uniquePath(path.join(this.holdingFolder, relPath));
    fs.mkdirSync(path.dirname(dest), { recursive: true });
    try { fs.renameSync(full, dest); }
    catch (e) {
      if (e.code !== 'EXDEV') throw e;
      fs.copyFileSync(full, dest);
      fs.unlinkSync(full);
    }
    console.log('Sealed: ' + relPath + ' (original moved to ' + dest + ')');
  }

  reindex() {
    try {
      this.sealPending();
      this.manifest = buildManifest(this.folderPath, { sealed: true });
      this.send({ type: 'register', bkt_address: this.config.bktAddress, entity_id: this.config.entityId, manifest: this.manifest });
      console.log('Re-indexed: ' + this.manifest.length + ' files; pushed updated manifest to relay.');
    } catch (e) { console.error('Reindex failed: ' + e.message); }
  }

  startWatching() {
    // Seal what is already in the folder, and list it, before watching.
    this.reindex();
    try {
      const self = this;
      this._watcher = fs.watch(this.folderPath, { persistent: true, recursive: true }, function (eventType, filename) {
        if (filename && isDotfile(path.basename(filename))) return;
        if (self._reindexTimer) clearTimeout(self._reindexTimer);
        self._reindexTimer = setTimeout(function () { self.reindex(); }, 600);
      });
      console.log('Watching folder recursively for changes (live index active).');
    } catch (e) {
      console.warn('Folder watch unavailable; live index disabled: ' + e.message);
    }
  }

  disconnect() {
    this.shouldReconnect = false;
    this.stopHeartbeat();
    if (this._sealRetry) { clearTimeout(this._sealRetry); this._sealRetry = null; }
    if (this._reindexTimer) { clearTimeout(this._reindexTimer); this._reindexTimer = null; }
    if (this._watcher) this._watcher.close();
    if (this.ws) this.ws.close();
  }
}

// --- Main ---
function main() {
  const config = parseArgs();
  console.log('=== OTN Local Bucket Agent ===');
  console.log('Folder:  ' + config.folder);
  console.log('Relay:   ' + config.relay);
  console.log('Bucket:  ' + config.bktAddress);
  console.log('PDF text extraction: ' + (pdfParse ? 'enabled' : 'DISABLED (install pdf-parse)'));
  console.log('Sealing: LOCKED. Run from the command line, the agent has no bucket key and refuses every request.');
  console.log('');
  const manifest = buildManifest(config.folder);
  console.log('Indexed ' + manifest.length + ' files:');
  for (const f of manifest) console.log('  ' + f.filename + ' (' + (f.size_bytes / 1024).toFixed(1) + ' KB, ' + f.mime_type + ')');
  console.log('');
  verify.fetchPubkeys(config.consentUrl)
    .then(function (n) { console.log('Loaded ' + n + ' consent verification key(s) from ' + config.consentUrl); })
    .catch(function (e) { console.warn('Could not preload consent key (will retry on demand): ' + e.message); });
  const relay = new RelayConnection(config, manifest, config.folder);
  relay.connect();
  relay.startWatching();
  process.on('SIGINT', () => { console.log('\nShutting down...'); relay.disconnect(); process.exit(0); });
  process.on('SIGTERM', () => { relay.disconnect(); process.exit(0); });
}

module.exports = { RelayConnection, buildManifest, parseArgs, LOCKED_MSG, UNCONFIRMED_MSG };
if (require.main === module) main();
