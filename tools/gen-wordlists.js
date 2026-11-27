'use strict';
// Generate the three student wordlists (200 entries each) for the AuthVault lab.
// dir-list.txt MUST contain the discovery path (dev, backup) + swagger/api-docs breadcrumbs.
// usernames.txt / passwords.txt are a deliberate dead end: NO pair is a valid login, and the
// victim's real password ("sunshine") is intentionally EXCLUDED from passwords.txt (crack it
// offline with rockyou instead). This trains "stop brute-forcing, start doing recon".
const fs = require('node:fs');
const path = require('node:path');

const OUT = path.resolve(__dirname, '..', 'wordlists');
const VICTIM_PASSWORD = 'sunshine'; // must never appear in passwords.txt

const dirBase = [
  'dev/backup', // the backup folder, as a direct path so a single-level fuzz finds it (no recursion)
  'dev', 'backup', 'swagger', 'api-docs', 'api', 'admin', 'administrator', 'login', 'logout',
  'dashboard', 'panel', 'config', 'conf', 'settings', 'setup', 'install', 'assets', 'static',
  'public', 'private', 'internal', 'secret', 'secrets', 'data', 'db', 'database', 'sql', 'dump',
  'css', 'js', 'img', 'images', 'fonts', 'media', 'files', 'file', 'upload', 'uploads', 'download',
  'downloads', 'docs', 'doc', 'documentation', 'help', 'support', 'status', 'health', 'metrics',
  'monitor', 'debug', 'test', 'tests', 'testing', 'tmp', 'temp', 'cache', 'logs', 'log', 'old',
  'new', 'archive', 'archives', 'bak', 'backups', 'export', 'exports', 'import', 'reports', 'report',
  'billing', 'invoices', 'users', 'user', 'account', 'accounts', 'profile', 'profiles', 'auth',
  'oauth', 'token', 'tokens', 'session', 'sessions', 'register', 'signup', 'signin', 'reset',
  'forgot', 'verify', 'email', 'mail', 'webmail', 'smtp', 'ftp', 'sftp', 'ssh', 'git', 'svn',
  'node_modules', 'vendor', 'lib', 'libs', 'src', 'build', 'dist', 'release', 'staging', 'prod',
  'production', 'demo', 'sandbox', 'beta', 'alpha', 'v1', 'v2', 'v3', 'api-v1', 'api-v2', 'graphql',
  'rest', 'rpc', 'soap', 'wsdl', 'xmlrpc', 'cgi-bin', 'bin', 'scripts', 'includes', 'inc', 'core',
  'system', 'sys', 'etc', 'home', 'root', 'www', 'web', 'site', 'app', 'apps', 'portal', 'intranet',
  'extranet', 'cms', 'wp-admin', 'wp-content', 'wp-includes', 'phpmyadmin', 'adminer', 'console',
  'manage', 'management', 'control', 'cp', 'cpanel', 'webadmin', 'siteadmin', 'superadmin', 'owner',
  'staff', 'team', 'employee', 'hr', 'finance', 'payroll', 'crm', 'erp', 'store', 'shop', 'cart',
  'checkout', 'payment', 'payments', 'order', 'orders', 'product', 'products', 'catalog', 'search',
  'query', 'api_keys', 'apikeys', 'keys', 'cert', 'certs', 'ssl', 'tls', 'pki', 'vault', 'kms',
  'env', 'environment', 'robots.txt', 'sitemap.xml', '.git', '.env', '.svn', '.htaccess', '.well-known',
  'readme', 'changelog', 'license', 'todo', 'notes', 'draft', 'drafts', 'wip', 'scratch', 'misc',
];

const userBase = [
  'admin', 'administrator', 'root', 'user', 'test', 'guest', 'demo', 'operator', 'support', 'service',
  'dev', 'developer', 'backup', 'info', 'sales', 'marketing', 'finance', 'hr', 'it', 'helpdesk',
  'john', 'jsmith', 'mjones', 'alice', 'bob', 'charlie', 'david', 'emma', 'frank', 'george', 'hannah',
  'ivan', 'james', 'karen', 'linda', 'michael', 'nancy', 'oscar', 'patricia', 'quinn', 'robert',
  'sarah', 'tom', 'victor', 'william', 'xavier', 'yvonne', 'zoe', 'adam', 'brian', 'carol', 'daniel',
  'eve', 'fiona', 'greg', 'helen', 'isaac', 'julia', 'kevin', 'laura', 'mark', 'nina', 'oliver',
  'paula', 'ryan', 'steve', 'tina', 'ursula', 'vince', 'wendy', 'aaron', 'betty', 'chris', 'diana',
  'edward', 'grace', 'henry', 'irene', 'jack', 'kate', 'leo', 'mary', 'nathan', 'olivia', 'peter',
  'rachel', 'simon', 'tracy', 'walter', 'amy', 'ben', 'cindy', 'derek', 'ellen', 'gary', 'holly',
  'jason', 'kelly', 'louis', 'megan', 'neil', 'owen', 'pam', 'ray', 'sandra', 'tony', 'vera',
  'webmaster', 'sysadmin', 'postmaster', 'noreply', 'noc', 'security', 'audit', 'billing', 'accounts',
  'manager', 'director', 'ceo', 'cto', 'intern', 'contractor', 'vendor', 'partner', 'client',
];

const passBase = [
  '123456', 'password', '12345678', 'qwerty', '123456789', '12345', '1234', '111111', '1234567',
  'dragon', '123123', 'baseball', 'abc123', 'football', 'monkey', 'letmein', 'shadow', 'master',
  '666666', 'qwertyuiop', '123321', 'mustang', '1234567890', '654321', 'superman', '1qaz2wsx',
  '7777777', '121212', '000000', 'qazwsx', '123qwe', 'killer', 'trustno1', 'jordan', 'jennifer',
  'zxcvbnm', 'asdfgh', 'hunter', 'buster', 'soccer', 'batman', 'andrew', 'tigger', 'charlie',
  'robert', 'thomas', 'hockey', 'ranger', 'daniel', 'starwars', 'klaster', '112233', 'george',
  'computer', 'michelle', 'jessica', 'pepper', 'zaq12wsx', '555555', '131313', 'freedom', '777777',
  'maggie', '159753', 'aaaaaa', 'ginger', 'joshua', 'cheese', 'amanda', 'summer', 'love', 'ashley',
  'nicole', 'chelsea', 'biteme', 'matthew', 'access', 'yankees', '987654321', 'dallas', 'austin',
  'thunder', 'taylor', 'matrix', 'william', 'corvette', 'hello', 'martin', 'heather', 'secret',
  'merlin', 'diamond', '1234qwer', 'gfhjkm', 'hammer', 'silver', '222222', '88888888', 'anthony',
  'justin', 'love123', 'flower', 'passw0rd', 'orange', 'michael1', 'liverpool', 'arsenal', 'chelsea1',
  'welcome', 'login', 'admin123', 'root123', 'changeme', 'password1', 'p@ssw0rd', 'qwerty123',
  'iloveyou', 'princess', 'rockyou', 'abc123456', 'q1w2e3r4', 'zxcvbn', 'asdf1234', 'test123',
];

const seasons = ['Spring', 'Summer', 'Autumn', 'Winter'];
const years = ['2019', '2020', '2021', '2022', '2023', '2024', '2025', '2026'];

function pad(set, pads, limit) {
  for (const p of pads) { if (set.size >= limit) break; set.add(p); }
}
function build(base, pads, limit, exclude = []) {
  const set = new Set();
  for (const b of base) { if (!exclude.includes(b)) set.add(b); }
  pad(set, pads, limit);
  return [...set].slice(0, limit);
}

// padding pools
const dirPads = [];
for (const b of ['backup', 'old', 'test', 'data', 'files', 'upload', 'site', 'app', 'report', 'export', 'temp', 'log', 'db', 'api', 'img', 'user', 'admin', 'config', 'cache', 'archive']) {
  for (let i = 1; i <= 12; i++) dirPads.push(`${b}${i}`);
}
const userPads = [];
for (let i = 1; i <= 60; i++) userPads.push(`user${i}`);
for (const n of ['john', 'mary', 'dave', 'anna', 'mike']) for (const y of years) userPads.push(`${n}${y}`);
const passPads = [];
for (const s of seasons) for (const y of years) passPads.push(`${s}${y}`, `${s}${y}!`);
for (const w of ['password', 'welcome', 'admin', 'summer', 'winter', 'dragon', 'monkey', 'hello']) for (let i = 1; i <= 9; i++) passPads.push(`${w}${i}`);
for (let i = 1000; i <= 1099; i++) passPads.push(String(i));

const dirList = build(dirBase, dirPads, 200);
const usernames = build(userBase, userPads, 200);
const passwords = build(passBase, passPads, 200, [VICTIM_PASSWORD]);

if (passwords.includes(VICTIM_PASSWORD)) throw new Error('victim password leaked into passwords.txt');
for (const need of ['dev', 'backup', 'dev/backup']) if (!dirList.includes(need)) throw new Error('dir-list missing ' + need);

fs.mkdirSync(OUT, { recursive: true });
fs.writeFileSync(path.join(OUT, 'dir-list.txt'), dirList.join('\n') + '\n');
fs.writeFileSync(path.join(OUT, 'usernames.txt'), usernames.join('\n') + '\n');
fs.writeFileSync(path.join(OUT, 'passwords.txt'), passwords.join('\n') + '\n');
console.log(`wrote dir-list.txt=${dirList.length} usernames.txt=${usernames.length} passwords.txt=${passwords.length}`);
console.log(`victim password "${VICTIM_PASSWORD}" excluded from passwords.txt: ${!passwords.includes(VICTIM_PASSWORD)}`);
