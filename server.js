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
const flags = require('./ctfw-flags');
const { build, verifyPassword } = require('./db');
const { JWT_SECRET } = require('./config');

const SECURE = process.env.SECURE === '1';
const PORT = Number(process.env.PORT) || 4000;
const db = build();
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
  res.status(code).type('application/json').send(flags.rewrite(req, JSON.stringify(obj)));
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
  app.get(['/dev/backup', '/dev/backup/'], (req, res) => res.type('html').send(autoIndex()));
  app.get('/dev/backup/:file', (req, res) => {
    const name = path.basename(String(req.params.file));
    if (name === 'config.js') { // the real config, secrets and all (this is the leak)
      return res.type('text/plain').send(flags.rewrite(req, fs.readFileSync(path.join(__dirname, 'config.js'), 'utf8')));
    }
    const p = path.join(__dirname, 'dev-backup', name);
    if (!fs.existsSync(p)) return res.status(404).type('text/plain').send('Not Found');
    res.type('text/plain').send(flags.rewrite(req, fs.readFileSync(p, 'utf8')));
  });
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

// ---- landing (wired to the API) ------------------------------------------
const LOGIN_PAGE = `<!DOCTYPE html><html><head><meta charset="utf-8"><title>AuthVault</title></head>
<body>
  <h1>AuthVault</h1>
  <p>Secure credential storage for teams.</p>
  <form id="login">
    <input id="u" placeholder="username" autocomplete="username">
    <input id="p" placeholder="password" type="password" autocomplete="current-password">
    <button type="submit">Sign in</button>
  </form>
  <pre id="out"></pre>
  <script>
    document.getElementById('login').addEventListener('submit', async (e) => {
      e.preventDefault();
      const out = document.getElementById('out');
      out.textContent = 'signing in...';
      try {
        const r = await fetch('/api/login', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ username: document.getElementById('u').value, password: document.getElementById('p').value }),
        });
        const data = await r.json();
        if (r.ok) {
          localStorage.setItem('token', data.token);
          out.textContent = 'Signed in as ' + data.role + '.' + (data.flag ? ' ' + data.flag : '');
        } else {
          out.textContent = 'Error ' + r.status + ': ' + (data.error || 'login failed');
        }
      } catch (err) { out.textContent = 'Request failed: ' + err.message; }
    });
  </script>
</body></html>`;
app.get('/', (req, res) => res.type('html').send(LOGIN_PAGE));

app.use((req, res) => res.status(404).type('text/plain').send('Not Found'));

app.listen(PORT, () => {
  console.log(`AuthVault listening on http://127.0.0.1:${PORT}  (SECURE=${SECURE ? '1' : ''})`);
  console.log('Flags: 5 (F1 dir-listing, F2 jwt-forge, F3 swagger, F4 sqli, F5 md5-crack)');
});
