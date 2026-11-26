'use strict';
// AuthVault — password + token helpers.  *** BACKUP COPY — do not deploy ***
const crypto = require('crypto');
const { JWT_SECRET, PASSWORD_PEPPER } = require('./config');

// Passwords are stored as md5(pepper + password). The pepper lives in config.js.
function hashPassword(pw) {
  return crypto.createHash('md5').update(PASSWORD_PEPPER + pw).digest('hex');
}

// Session tokens are HS256 JWTs signed with JWT_SECRET.
function issueToken(user) {
  const header = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url');
  const body = Buffer.from(JSON.stringify({ sub: user.id, username: user.username, role: user.role })).toString('base64url');
  const data = header + '.' + body;
  const sig = crypto.createHmac('sha256', JWT_SECRET).update(data).digest('base64url');
  return data + '.' + sig;
}

module.exports = { hashPassword, issueToken };
