const express = require('express');
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');

const app = express();
const DATA_FILE = path.join(__dirname, 'accounts.json');
const PORT = process.env.PORT || 3000;
const OWNER_USERNAME = String(process.env.OWNER_USERNAME || 'Ethan32').trim();
const OWNER_PASSWORD = process.env.OWNER_PASSWORD || '';
const ADMIN_USERNAMES = String(process.env.ADMIN_USERNAMES || 'EthanM32').split(',').map(x => x.trim().toLowerCase()).filter(Boolean);
const sessions = new Map();

app.disable('x-powered-by');
app.use(express.json({ limit: '1mb' }));
app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'same-origin');
  res.setHeader('X-Frame-Options', 'DENY');
  next();
});

function readData() {
  if (!fs.existsSync(DATA_FILE)) return { users: [], requests: [] };
  const raw = JSON.parse(fs.readFileSync(DATA_FILE, 'utf8'));
  // Migrate the original server's array format and hash its old plaintext passwords.
  if (Array.isArray(raw)) {
    const users = raw.filter(u => u && u.username && u.password).map(u => ({
      id: crypto.randomUUID(), username: String(u.username), passwordHash: hashPassword(String(u.password)),
      role: String(u.username).toLowerCase() === OWNER_USERNAME.toLowerCase() ? 'owner' : 'member',
      createdAt: new Date().toISOString(), profilePicture: defaultPicture(u.username), customBlooks: []
    }));
    const migrated = { users, requests: [] };
    writeData(migrated);
    return migrated;
  }
  return { users: Array.isArray(raw.users) ? raw.users : [], requests: Array.isArray(raw.requests) ? raw.requests : [] };
}
function writeData(data) {
  const temp = DATA_FILE + '.tmp';
  fs.writeFileSync(temp, JSON.stringify(data, null, 2), { mode: 0o600 });
  fs.renameSync(temp, DATA_FILE);
}
function hashPassword(password, salt = crypto.randomBytes(16).toString('hex')) {
  const derived = crypto.scryptSync(password, salt, 64).toString('hex');
  return salt + ':' + derived;
}
function verifyPassword(password, stored) {
  if (!stored || !stored.includes(':')) return false;
  const [salt, expected] = stored.split(':');
  const actual = crypto.scryptSync(password, salt, 64);
  const target = Buffer.from(expected, 'hex');
  return actual.length === target.length && crypto.timingSafeEqual(actual, target);
}
function defaultPicture(username) {
  const map = { jjcuber: 'bird', ethan32: 'pikachu', turkey: 'turkey-hat', shovel: 'shovel', thatonedonut: 'donut', cookie: 'cookie', minti: 'minti' };
  return map[String(username).toLowerCase()] || 'default';
}
function safeUser(user) {
  return { id: user.id, username: user.username, role: user.role || 'member',
    profilePicture: user.profilePicture || defaultPicture(user.username),
    customBlooks: Array.isArray(user.customBlooks) ? user.customBlooks : [] };
}
function sessionUser(req) {
  const token = (req.headers.cookie || '').split(';').map(x => x.trim()).find(x => x.startsWith('jellylet_session='));
  if (!token) return null;
  const key = decodeURIComponent(token.slice('jellylet_session='.length));
  const userId = sessions.get(key);
  if (!userId) return null;
  const data = readData();
  return data.users.find(u => u.id === userId) || null;
}
function requireAuth(req, res, next) {
  const user = sessionUser(req);
  if (!user) return res.status(401).json({ message: 'Please log in again.' });
  req.user = user;
  next();
}
function requireAdmin(req, res, next) {
  if (!req.user || !['admin', 'owner'].includes(req.user.role))
    return res.status(403).json({ message: 'Admin permission required.' });
  next();
}
function requireOwner(req, res, next) {
  if (!req.user || req.user.role !== 'owner' || req.user.username.toLowerCase() !== OWNER_USERNAME.toLowerCase())
    return res.status(403).json({ message: 'Owner permission required.' });
  next();
}
function validUsername(value) {
  return typeof value === 'string' && /^[A-Za-z0-9_]{3,20}$/.test(value);
}
function cleanText(value, max = 60) {
  return typeof value === 'string' ? value.trim().slice(0, max) : '';
}

const initial = readData();
if (OWNER_PASSWORD) {
  let owner = initial.users.find(u => u.username.toLowerCase() === OWNER_USERNAME.toLowerCase());
  if (!owner) {
    owner = { id: crypto.randomUUID(), username: OWNER_USERNAME, passwordHash: hashPassword(OWNER_PASSWORD),
      role: 'owner', createdAt: new Date().toISOString(), profilePicture: defaultPicture(OWNER_USERNAME), customBlooks: [] };
    initial.users.push(owner);
  } else {
    // Preserve the existing owner's password so a deploy/restart cannot lock them out.
    owner.role = 'owner';
  }
  writeData(initial);
} else {
  console.warn('OWNER_PASSWORD is not set. Configure it in your host environment before using owner/admin tools.');
}
// Promote configured admin accounts whenever the server starts; the owner remains separate.
for (const user of initial.users) {
  if (ADMIN_USERNAMES.includes(String(user.username).toLowerCase()) && user.role !== 'owner') user.role = 'admin';
}
writeData(initial);

app.post('/api/register', (req, res) => {
  const username = cleanText(req.body.username, 20);
  const password = typeof req.body.password === 'string' ? req.body.password : '';
  if (!validUsername(username)) return res.status(400).json({ message: 'Username must be 3–20 letters, numbers, or underscores.' });
  if (password.length < 8 || password.length > 128) return res.status(400).json({ message: 'Password must be at least 8 characters.' });
  if (username.toLowerCase() === OWNER_USERNAME.toLowerCase()) return res.status(409).json({ message: 'That username is reserved.' });
  const data = readData();
  if (data.users.some(u => u.username.toLowerCase() === username.toLowerCase())) return res.status(409).json({ message: 'Username already taken.' });
  const user = { id: crypto.randomUUID(), username, passwordHash: hashPassword(password), role: ADMIN_USERNAMES.includes(username.toLowerCase()) ? 'admin' : 'member',
    createdAt: new Date().toISOString(), profilePicture: defaultPicture(username), customBlooks: [] };
  data.users.push(user); writeData(data);
  const token = crypto.randomBytes(32).toString('hex'); sessions.set(token, user.id);
  res.setHeader('Set-Cookie', 'jellylet_session=' + encodeURIComponent(token) + '; HttpOnly; SameSite=Lax; Path=/; Max-Age=604800' + (process.env.NODE_ENV === 'production' ? '; Secure' : ''));
  res.status(201).json({ user: safeUser(user) });
});
app.post('/api/login', (req, res) => {
  const username = cleanText(req.body.username, 20);
  const password = typeof req.body.password === 'string' ? req.body.password : '';
  const data = readData();
  const user = data.users.find(u => u.username.toLowerCase() === username.toLowerCase());
  if (!user || !verifyPassword(password, user.passwordHash)) return res.status(401).json({ message: 'Invalid username or password.' });
  const token = crypto.randomBytes(32).toString('hex'); sessions.set(token, user.id);
  res.setHeader('Set-Cookie', 'jellylet_session=' + encodeURIComponent(token) + '; HttpOnly; SameSite=Lax; Path=/; Max-Age=604800' + (process.env.NODE_ENV === 'production' ? '; Secure' : ''));
  res.json({ user: safeUser(user) });
});
app.post('/api/logout', (req, res) => {
  const token = (req.headers.cookie || '').split(';').map(x => x.trim()).find(x => x.startsWith('jellylet_session='));
  if (token) sessions.delete(decodeURIComponent(token.slice('jellylet_session='.length)));
  res.setHeader('Set-Cookie', 'jellylet_session=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0' + (process.env.NODE_ENV === 'production' ? '; Secure' : ''));
  res.json({ ok: true });
});
app.get('/api/me', requireAuth, (req, res) => res.json({ user: safeUser(req.user) }));
app.get('/api/my-blooks', requireAuth, (req, res) => res.json({ blooks: req.user.customBlooks || [] }));

// User changes are queued for the owner. Passwords are hashed before being queued.
app.post('/api/settings/request', requireAuth, (req, res) => {
  const type = req.body.type;
  const data = readData();
  const user = data.users.find(u => u.id === req.user.id);
  let payload = {};
  if (type === 'username') {
    const next = cleanText(req.body.username, 20);
    if (!validUsername(next)) return res.status(400).json({ message: 'Username must be 3–20 letters, numbers, or underscores.' });
    if (data.users.some(u => u.username.toLowerCase() === next.toLowerCase())) return res.status(409).json({ message: 'That username is already taken.' });
    payload.username = next;
  } else if (type === 'password') {
    const next = typeof req.body.password === 'string' ? req.body.password : '';
    if (next.length < 8 || next.length > 128) return res.status(400).json({ message: 'New password must be at least 8 characters.' });
    payload.passwordHash = hashPassword(next);
  } else if (type === 'delete') {
    payload.confirmUsername = user.username;
  } else return res.status(400).json({ message: 'Unknown request type.' });
  data.requests.push({ id: crypto.randomUUID(), userId: user.id, username: user.username, type, payload,
    status: 'pending', createdAt: new Date().toISOString() });
  writeData(data);
  res.status(201).json({ message: 'Request sent to the owner for approval.' });
});

app.get('/api/admin/users', requireAuth, requireAdmin, (req, res) => {
  const data = readData();
  const requests = req.user.role === 'owner' ? data.requests.filter(r => r.status === 'pending').map(({ payload, ...r }) => r) : [];
  res.json({ users: data.users.map(safeUser), requests, viewerRole: req.user.role });
});
app.post('/api/admin/reset-password', requireAuth, requireAdmin, (req, res) => {
  const username = cleanText(req.body.username, 20);
  const password = typeof req.body.password === 'string' ? req.body.password : '';
  if (password.length < 8 || password.length > 128) return res.status(400).json({ message: 'Password must be at least 8 characters.' });
  const data = readData(); const target = data.users.find(u => u.username.toLowerCase() === username.toLowerCase());
  if (!target) return res.status(404).json({ message: 'User not found.' });
  target.passwordHash = hashPassword(password); writeData(data);
  for (const [token, id] of sessions) if (id === target.id) sessions.delete(token);
  res.json({ message: 'Password reset. The user must log in again.' });
});
app.post('/api/admin/approve-request', requireAuth, requireOwner, (req, res) => {
  const data = readData(); const item = data.requests.find(r => r.id === req.body.id && r.status === 'pending');
  if (!item) return res.status(404).json({ message: 'Pending request not found.' });
  const target = data.users.find(u => u.id === item.userId);
  if (!target) return res.status(404).json({ message: 'Account no longer exists.' });
  if (item.type === 'username') {
    if (data.users.some(u => u.id !== target.id && u.username.toLowerCase() === item.payload.username.toLowerCase()))
      return res.status(409).json({ message: 'That username is now taken.' });
    target.username = item.payload.username;
  } else if (item.type === 'password') {
    target.passwordHash = item.payload.passwordHash;
    for (const [token, id] of sessions) if (id === target.id) sessions.delete(token);
  } else if (item.type === 'delete') {
    if (target.role === 'owner') return res.status(403).json({ message: 'The owner account cannot be deleted here.' });
    data.users = data.users.filter(u => u.id !== target.id);
    for (const [token, id] of sessions) if (id === target.id) sessions.delete(token);
  }
  item.status = 'approved'; item.reviewedAt = new Date().toISOString(); writeData(data);
  res.json({ message: item.type === 'delete' ? 'Account deleted.' : 'Request approved.' });
});
app.post('/api/admin/reject-request', requireAuth, requireOwner, (req, res) => {
  const data = readData(); const item = data.requests.find(r => r.id === req.body.id && r.status === 'pending');
  if (!item) return res.status(404).json({ message: 'Pending request not found.' });
  item.status = 'rejected'; item.reviewedAt = new Date().toISOString(); delete item.payload; writeData(data);
  res.json({ message: 'Request rejected.' });
});
app.post('/api/admin/grant-blook', requireAuth, requireAdmin, (req, res) => {
  const username = cleanText(req.body.username, 20);
  const name = cleanText(req.body.name, 50);
  const rarity = cleanText(req.body.rarity || 'custom', 20);
  const imageUrl = cleanText(req.body.imageUrl, 500);
  if (!name) return res.status(400).json({ message: 'Enter a Blook name.' });
  if (imageUrl && !/^https:\/\//i.test(imageUrl)) return res.status(400).json({ message: 'Blook image must use an HTTPS URL.' });
  const data = readData(); const target = data.users.find(u => u.username.toLowerCase() === username.toLowerCase());
  if (!target) return res.status(404).json({ message: 'User not found.' });
  target.customBlooks = Array.isArray(target.customBlooks) ? target.customBlooks : [];
  target.customBlooks.push({ id: crypto.randomUUID(), name, rarity, imageUrl, grantedAt: new Date().toISOString() });
  writeData(data); res.json({ message: 'Custom Blook added to ' + target.username + '.' });
});
app.post('/api/admin/profile-picture', requireAuth, requireAdmin, (req, res) => {
  const username = cleanText(req.body.username, 20);
  const picture = cleanText(req.body.picture, 40);
  const allowed = ['bird','pikachu','turkey-hat','shovel','donut','cookie','minti','alien','default'];
  if (!allowed.includes(picture)) return res.status(400).json({ message: 'Unknown profile picture.' });
  const data = readData(); const target = data.users.find(u => u.username.toLowerCase() === username.toLowerCase());
  if (!target) return res.status(404).json({ message: 'User not found.' });
  target.profilePicture = picture; writeData(data);
  res.json({ message: 'Profile picture updated.' });
});

app.use('/api', (err, req, res, next) => {
  console.error(err);
  res.status(500).json({ message: 'Server error.' });
});
app.use(express.static(path.join(__dirname)));
app.get('*', (req, res) => res.sendFile(path.join(__dirname, 'index.html')));
app.listen(PORT, '0.0.0.0', () => console.log('Jellylet server listening on ' + PORT));
