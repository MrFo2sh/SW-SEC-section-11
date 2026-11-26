'use strict';
// In-memory SQLite for the AuthVault lab. Passwords are stored as md5(PEPPER + password) in the
// vulnerable build (A02: fast, unsalted-speed hash + a pepper that lives in config.js). In SECURE
// mode they are stored with scrypt (slow) and the admin search is parameterised.
const Database = require('better-sqlite3');
const crypto = require('node:crypto');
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

function build() {
  const db = new Database(':memory:');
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
