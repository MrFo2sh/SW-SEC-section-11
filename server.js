'use strict';
// AuthVault — an intentionally vulnerable teaching lab (OWASP A05 misconfig + A02 crypto failures).
// Chain: expose /dev/backup (A05) -> read config secrets (A02) -> forge admin JWT (A02) ->
//        reach Swagger left on in prod (A05) -> SQLi the documented admin search (A03) ->
//        dump md5(pepper+pw) hashes, crack offline, log in as the victim (A02).
// Run vulnerable:  PORT=4000 node server.js
// Run remediated:  SECURE=1 PORT=4000 node server.js
const express = require('express');
const crypto = require('node:crypto');
const path = require('node:path');
const fs = require('node:fs');
const { build, verifyPassword } = require('./db');
const { JWT_SECRET } = require('./config');

const SECURE = process.env.SECURE === '1';
const PORT = Number(process.env.PORT) || 4000;
let db; // assigned asynchronously at startup (sql.js / WASM)
const app = express();
app.use(express.json());
app.disable('x-powered-by');

// ---- helpers -------------------------------------------------------------
const b64url = (s) => Buffer.from(s).toString('base64url');
function signJwt(payload) {
  const data = b64url(JSON.stringify({ alg: 'HS256', typ: 'JWT' })) + '.' + b64url(JSON.stringify(payload));
  return data + '.' + crypto.createHmac('sha256', JWT_SECRET).update(data).digest('base64url');
}
function verifyJwt(token) {
  const p = String(token || '').split('.');
  if (p.length !== 3) return null;
  const expect = crypto.createHmac('sha256', JWT_SECRET).update(p[0] + '.' + p[1]).digest('base64url');
  if (p[2].length !== expect.length) return null;
  if (!crypto.timingSafeEqual(Buffer.from(p[2]), Buffer.from(expect))) return null;
  try { return JSON.parse(Buffer.from(p[1], 'base64url').toString()); } catch { return null; }
}
const bearer = (req) => (req.headers.authorization || '').replace(/^Bearer\s+/i, '');
function sendFlagged(req, res, obj, code = 200) {
  res.status(code).json(obj);
}
function requireAdmin(req, res, next) {
  const u = verifyJwt(bearer(req));
  if (!u) return res.status(401).json({ error: 'missing or invalid token' });
  if (u.role !== 'admin') return res.status(403).json({ error: 'admin only' });
  req.user = u;
  next();
}

// ---- brute-force dead end: a real rate limit on login (A02 lesson: online controls do not ----
// protect offline-crackable hashes). There is no working username/password in the wordlists.
const attempts = new Map(); // ip -> { n, resetAt }
function rateLimited(ip) {
  const now = Date.now();
  let a = attempts.get(ip);
  if (!a || now > a.resetAt) { a = { n: 0, resetAt: now + 60000 }; attempts.set(ip, a); }
  a.n += 1;
  return a.n > 8; // after 8 tries in a minute, lock out
}

// ---- A05: directory listing of a backup folder left in the web root ----------------------
const BACKUP_FILES = [
  { name: 'auth.js', size: 812, date: '02-Oct-2026 14:11' },
  { name: 'config.js', size: 364, date: '02-Oct-2026 14:11' },
  { name: 'notes.txt', size: 240, date: '18-Nov-2026 09:03' },
  { name: 'package.json', size: 428, date: '30-Sep-2026 17:40' },
];
function autoIndex() {
  const rows = ['<a href="../">../</a>']
    .concat(BACKUP_FILES.map((f) => {
      const link = `<a href="${f.name}">${f.name}</a>`;
      return link + ' '.repeat(Math.max(1, 28 - f.name.length)) + f.date + '   ' + f.size;
    }));
  return `<!DOCTYPE html><html><head><title>Index of /dev/backup</title></head>
<body><h1>Index of /dev/backup</h1><hr><pre>\n${rows.join('\n')}\n</pre><hr></body></html>`;
}
if (!SECURE) {
  // strict router so /dev/backup and /dev/backup/ are distinct (no redirect loop)
  const backup = express.Router({ strict: true });
  // redirect the no-slash form so relative links resolve under /dev/backup/ (as a real autoindex does)
  backup.get('/dev/backup', (req, res) => res.redirect(301, '/dev/backup/'));
  backup.get('/dev/backup/', (req, res) => res.type('html').send(autoIndex()));
  backup.get('/dev/backup/:file', (req, res) => {
    const name = path.basename(String(req.params.file));
    if (name === 'config.js') { // the real config, secrets and all (this is the leak)
      return res.type('text/plain').send(fs.readFileSync(path.join(__dirname, 'config.js'), 'utf8'));
    }
    const p = path.join(__dirname, 'dev-backup', name);
    if (!fs.existsSync(p)) return res.status(404).type('text/plain').send('Not Found');
    res.type('text/plain').send(fs.readFileSync(p, 'utf8'));
  });
  app.use(backup);
}

// ---- auth ----------------------------------------------------------------
app.post('/api/login', (req, res) => {
  const ip = req.ip || req.socket.remoteAddress || 'local';
  if (rateLimited(ip)) return res.status(429).json({ error: 'too many attempts, slow down' });
  const { username, password } = req.body || {};
  const row = db.prepare('SELECT * FROM users WHERE username = ?').get(String(username || ''));
  if (!row || !verifyPassword(row.password_md5, String(password || ''))) {
    return res.status(401).json({ error: 'invalid credentials' }); // uniform: no user enumeration
  }
  attempts.delete(ip);
  const token = signJwt({ sub: row.id, username: row.username, role: row.role });
  const out = { token, username: row.username, role: row.role };
  if (row.username === 'mjones') out.flag = 'FLAG{crypto_weak_hash_cracked}'; // F5: only via the real cracked password
  sendFlagged(req, res, out);
});

app.get('/api/me', (req, res) => {
  const u = verifyJwt(bearer(req));
  if (!u) return res.status(401).json({ error: 'missing or invalid token' });
  res.json({ username: u.username, role: u.role });
});

// ---- A02/A01: admin area, reachable by forging a token with the leaked JWT_SECRET ----------
app.get('/api/admin', requireAdmin, (req, res) => {
  sendFlagged(req, res, { ok: true, message: 'admin dashboard', flag: 'FLAG{crypto_jwt_forge_admin}' });
});

app.get('/api/admin/users', requireAdmin, (req, res) => {
  const rows = db.prepare('SELECT id, username, display_name, role FROM users').all();
  sendFlagged(req, res, { users: rows });
});

// ---- A05: Swagger / OpenAPI left enabled in production (admin only) ------------------------
if (!SECURE) {
  app.get(['/api-docs', '/api-docs/', '/swagger.json'], requireAdmin, (req, res) => {
    const doc = {
      openapi: '3.0.0',
      info: { title: 'AuthVault Internal API', version: '1.4.0', description: 'Internal docs — FLAG{misconfig_swagger_exposed}' },
      paths: {
        '/api/admin/users': { get: { summary: 'List all users' } },
        '/api/admin/search': {
          get: {
            summary: 'Search users by display name',
            parameters: [{ name: 'q', in: 'query', required: true, schema: { type: 'string' },
              description: 'Matched with LIKE %q% against display_name' }],
          },
        },
      },
    };
    sendFlagged(req, res, doc);
  });
}

// ---- A03: SQL injection in the documented admin search ------------------------------------
app.get('/api/admin/search', requireAdmin, (req, res) => {
  const q = String(req.query.q ?? '');
  if (SECURE) {
    const rows = db.prepare('SELECT id, username, display_name, role FROM users WHERE display_name LIKE ?').all('%' + q + '%');
    return sendFlagged(req, res, { results: rows });
  }
  const sql = `SELECT id, username, display_name, role FROM users WHERE display_name LIKE '%${q}%'`;
  try {
    const rows = db.prepare(sql).all();
    sendFlagged(req, res, { results: rows });
  } catch (e) {
    // A05: verbose error — leaks the query and the stack
    res.status(500).json({ error: e.message, sql, stack: String(e.stack).split('\n').slice(0, 4) });
  }
});

// ---- landing (wired to the API, styled to match the house pixel UI) -------
const STYLE = `
  :root{--bg:#e8ecf4;--panel:#fff;--ink:#141c2b;--muted:#4b5a72;--accent:#1d4ed8;--accent-bg:#dde6fb;--border:#141c2b;--err:#b4231a;--ok:#15803d}
  *{box-sizing:border-box}
  body{margin:0;min-height:100vh;background:var(--bg);color:var(--ink);font:20px/1.45 "VT323",ui-monospace,Consolas,monospace}
  .brand{font:16px/1 "Press Start 2P",monospace;color:var(--accent);text-transform:uppercase;display:flex;align-items:center;gap:10px}
  .brand i{width:12px;height:12px;background:var(--accent);display:inline-block;box-shadow:inset -3px -3px 0 rgba(0,0,0,.25)}
  .center{min-height:100vh;display:flex;align-items:center;justify-content:center;padding:24px}
  .panel{background:var(--panel);border:2px solid var(--border);box-shadow:5px 5px 0 var(--border);padding:24px;max-width:520px;width:100%}
  .boot{color:var(--muted);font-size:16px;margin-bottom:16px}
  h2{font:12px/1.5 "Press Start 2P",monospace;margin:0 0 6px}
  .muted{color:var(--muted)}
  label{display:block;font:9px/1 "Press Start 2P",monospace;color:var(--muted);text-transform:uppercase;margin:16px 0 6px}
  input{width:100%;padding:10px 12px;font:20px "VT323",ui-monospace,monospace;border:2px solid var(--border);background:var(--bg);color:var(--ink)}
  input:focus{outline:none;border-color:var(--accent);box-shadow:0 0 0 2px var(--accent-bg)}
  button{margin-top:20px;padding:12px 18px;font:10px/1 "Press Start 2P",monospace;text-transform:uppercase;border:2px solid var(--border);background:var(--accent);color:#fff;cursor:pointer;box-shadow:3px 3px 0 var(--border)}
  button:hover{background:#1740b0}
  button:active{transform:translate(1px,1px);box-shadow:2px 2px 0 var(--border)}
  .note{margin-top:16px;font-size:18px;min-height:1.2em;white-space:pre-wrap;word-break:break-word}
  .note.ok{color:var(--ok)} .note.err{color:var(--err)}
`;
const LOGIN_PAGE = `<!doctype html><html lang="en"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>AuthVault</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link href="https://fonts.googleapis.com/css2?family=Press+Start+2P&family=VT323&display=swap" rel="stylesheet">
<style>${STYLE}</style></head><body>
<div class="center"><div class="panel">
  <div class="boot">AUTHVAULT OS 1.4 — READY</div>
  <div class="brand" style="margin-bottom:18px"><i></i> AuthVault</div>
  <h2>Sign in</h2>
  <p class="muted" style="font-size:17px;margin:0">Secure credential storage for teams.</p>
  <form id="login" autocomplete="off">
    <label>Username</label><input id="u" name="username" autofocus required>
    <label>Password</label><input id="p" name="password" type="password" required>
    <button type="submit">Sign in</button>
    <div class="note" id="out"></div>
  </form>
</div></div>
<script>
  var f=document.getElementById('login'),out=document.getElementById('out');
  f.addEventListener('submit',function(ev){ev.preventDefault();out.className='note';out.textContent='signing in...';
    fetch('/api/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({username:document.getElementById('u').value.trim(),password:document.getElementById('p').value})})
    .then(function(r){return r.json().then(function(j){return {ok:r.ok,status:r.status,j:j};});})
    .then(function(x){if(x.ok&&x.j.token){localStorage.setItem('av_token',x.j.token);out.className='note ok';out.textContent='Signed in as '+x.j.role+'.'+(x.j.flag?'\\n'+x.j.flag:'');return;}out.className='note err';out.textContent='Error '+x.status+': '+((x.j&&x.j.error)||'login failed');})
    .catch(function(err){out.className='note err';out.textContent='Request failed: '+err.message;});});
</script>
</body></html>`;
app.get('/', (req, res) => res.type('html').send(LOGIN_PAGE));

app.use((req, res) => res.status(404).type('text/plain').send('Not Found'));

(async () => {
  db = await build();
  app.listen(PORT, () => {
    console.log(`AuthVault listening on http://127.0.0.1:${PORT}  (SECURE=${SECURE ? '1' : ''})`);
    console.log('Flags: 5 (F1 dir-listing, F2 jwt-forge, F3 swagger, F4 sqli, F5 md5-crack)');
  });
})().catch((e) => { console.error('startup failed:', e); process.exit(1); });
