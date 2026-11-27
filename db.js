'use strict';
// In-memory SQLite for the AuthVault lab, via sql.js (SQLite compiled to WebAssembly).
// Pure JS/WASM: no native build, no prebuilt binaries — installs and runs on any Node/OS.
// It is real SQLite, so the admin-search SQL injection behaves identically for sqlmap.
// Passwords are md5(PEPPER + password) in the vulnerable build (A02); scrypt in SECURE mode.
const crypto = require('node:crypto');
const path = require('node:path');
const initSqlJs = require('sql.js');
const { PASSWORD_PEPPER } = require('./config');

const SECURE = process.env.SECURE === '1';

const md5 = (s) => crypto.createHash('md5').update(s).digest('hex');
const vulnHash = (pw) => md5(PASSWORD_PEPPER + pw);
const scryptHash = (pw) => {
  const salt = crypto.randomBytes(16);
  return 'scrypt$' + salt.toString('hex') + '$' + crypto.scryptSync(pw, salt, 32).toString('hex');
};
const hash = (pw) => (SECURE ? scryptHash(pw) : vulnHash(pw));

function verifyPassword(stored, pw) {
  if (String(stored).startsWith('scrypt$')) {
    const [, saltHex, want] = String(stored).split('$');
    const got = crypto.scryptSync(pw, Buffer.from(saltHex, 'hex'), 32).toString('hex');
    return got === want;
  }
  return stored === vulnHash(pw);
}

// thin wrapper giving sql.js a better-sqlite3-style prepare().get()/.all()/.run() surface
function wrap(raw) {
  return {
    exec: (sql) => raw.run(sql),
    prepare: (sql) => ({
      run: (...params) => raw.run(sql, params),
      get: (...params) => {
        const st = raw.prepare(sql);
        try { st.bind(params); return st.step() ? st.getAsObject() : undefined; } finally { st.free(); }
      },
      all: (...params) => {
        const st = raw.prepare(sql);
        try {
          if (params.length) st.bind(params);
          const rows = [];
          while (st.step()) rows.push(st.getAsObject());
          return rows;
        } finally { st.free(); }
      },
    }),
  };
}

async function build() {
  const SQL = await initSqlJs({ locateFile: (f) => path.join(path.dirname(require.resolve('sql.js')), f) });
  const db = wrap(new SQL.Database());
  db.exec(`
    CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT UNIQUE, display_name TEXT, role TEXT, password_md5 TEXT);
    CREATE TABLE secrets (id INTEGER PRIMARY KEY, label TEXT, value TEXT);
  `);
  const rnd = () => crypto.randomBytes(18).toString('hex'); // strong, not on any wordlist
  const ins = db.prepare('INSERT INTO users (id, username, display_name, role, password_md5) VALUES (?,?,?,?,?)');
  const users = [
    [1, 'admin', 'Site Administrator', 'admin', hash(rnd())],       // reachable only by forging a token
    [2, 'mjones', 'Marcus Jones (Finance)', 'user', hash('sunshine')], // the crack target (F5)
    [3, 'alice', 'Alice Turner', 'user', hash(rnd())],
    [4, 'bob', 'Bob Reyes', 'user', hash(rnd())],
    [5, 'support', 'Support Desk', 'support', hash(rnd())],
  ];
  for (const u of users) ins.run(...u);
  db.prepare('INSERT INTO secrets (id, label, value) VALUES (?,?,?)').run(1, 'flag', 'FLAG{sqli_user_table_dump}');
  db.prepare('INSERT INTO secrets (id, label, value) VALUES (?,?,?)').run(2, 'note', 'rotate the signing key quarterly');
  return db;
}

module.exports = { build, hash, md5, verifyPassword, SECURE };
