'use strict';
// CTF Watch per-student signed flags.
// When CTFW_FLAG_KEY is set and the request carries a valid X-CTFW-* signature, every FLAG{base}
// in the response body is rewritten to the student's own FLAG{base_<12 hex>}. Otherwise the dev
// flag FLAG{base} is left as-is. Formula matches the ctf-watch proxy (studentFlag).
const crypto = require('node:crypto');

const KEY = process.env.CTFW_FLAG_KEY || '';
const WINDOW_MS = 5 * 60 * 1000; // signature freshness

// flag base -> stable id used inside the per-student signature (do not renumber once live)
const IDS = {
  misconfig_exposed_config: 1,
  crypto_jwt_forge_admin: 2,
  misconfig_swagger_exposed: 3,
  sqli_user_table_dump: 4,
  crypto_weak_hash_cracked: 5,
};

function student(req) {
  if (!KEY) return null;
  const enc = req.headers['x-ctfw-student'];
  const ts = req.headers['x-ctfw-ts'];
  const sig = req.headers['x-ctfw-sig'];
  if (!enc || !ts || !sig) return null;
  if (!/^\d+$/.test(String(ts)) || Math.abs(Date.now() - Number(ts)) > WINDOW_MS) return null;
  let rid;
  try { rid = decodeURIComponent(String(enc)); } catch { return null; }
  const expect = crypto.createHmac('sha256', KEY).update(`v1|${rid}|${ts}`).digest('hex');
  const got = String(sig);
  if (got.length !== expect.length) return null;
  if (!crypto.timingSafeEqual(Buffer.from(got), Buffer.from(expect))) return null;
  return rid;
}

function sign(base, rid) {
  const id = IDS[base];
  if (!id) return `FLAG{${base}}`;
  const h = crypto.createHmac('sha256', KEY).update(`v1|${id}|${rid}`).digest('hex').slice(0, 12);
  return `FLAG{${base}_${h}}`;
}

// rewrite every FLAG{base} in a body to the per-student flag (dev flag stays if unsigned/invalid)
function rewrite(req, text) {
  const rid = student(req);
  if (!rid) return String(text);
  return String(text).replace(/FLAG\{([a-z0-9_]+)\}/g, (m, base) => (IDS[base] ? sign(base, rid) : m));
}

module.exports = { student, sign, rewrite, IDS };
