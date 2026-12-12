// Winflow: run with "node server.js" (Node 18+). No packages needed.
const http = require('http'), fs = require('fs'), path = require('path'), crypto = require('crypto');
const PORT = process.env.PORT || 3000;
const DATA = path.join(__dirname, 'data'), FILES = path.join(DATA, 'files'), DB = path.join(DATA, 'db.json');
fs.mkdirSync(FILES, { recursive: true });
const db = fs.existsSync(DB) ? JSON.parse(fs.readFileSync(DB)) : { users: [], groups: [], messages: [] };
const save = () => { fs.writeFileSync(DB + '.tmp', JSON.stringify(db)); fs.renameSync(DB + '.tmp', DB); };
const uid = () => crypto.randomBytes(12).toString('hex');
const hash = (p, salt) => crypto.scryptSync(String(p), salt, 64).toString('hex');
const setPassword = (u, p) => { u.salt = uid(); u.hash = hash(p, u.salt); };

if (!db.users.length) {
  const pw = 'HIL@2027';
  const u = { id: uid(), name: 'Admin', username: 'admin', admin: true, active: true };
  setPassword(u, pw); db.users.push(u); save();
  console.log(`\nFirst run. Log in as  admin  /  ${pw}   (write this down)\n`);
}

const sessions = new Map(), streams = new Map(), fails = new Map();
const broadcast = () => streams.forEach(set => set.forEach(r => r.write('data: update\n\n')));
const kick = id => {
  sessions.forEach((v, k) => v === id && sessions.delete(k));
  (streams.get(id) || []).forEach(r => r.end());
};
const canSee = (u, chat) => {
  const [type, a, b] = String(chat).split(':');
  if (type === 'g') return db.groups.some(g => g.id === a && g.members.includes(u.id));
  return type === 'd' && a < b && (a === u.id || b === u.id) && [a, b].every(i => db.users.some(x => x.id === i));
};
const json = (res, code, obj, headers = {}) => { res.writeHead(code, { 'Content-Type': 'application/json', ...headers }); res.end(JSON.stringify(obj)); };
const body = req => new Promise((ok, no) => {
  let s = '';
  req.on('data', c => { s += c; if (s.length > 8e6) { no(new Error('Too large')); req.destroy(); } });
  req.on('end', () => { try { ok(JSON.parse(s || '{}')); } catch (e) { no(e); } });
});

http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url, 'http://x'), p = url.pathname;
    if (p === '/') { res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' }); return res.end(fs.readFileSync(path.join(__dirname, 'index.html'))); }
    if (p === '/app.webmanifest') { res.writeHead(200, { 'Content-Type': 'application/manifest+json' }); return res.end(JSON.stringify({ name: 'Winflow', short_name: 'Winflow', start_url: '/', display: 'standalone', background_color: '#0f3d4c', theme_color: '#0f3d4c', icons: [{ src: '/icon.svg', sizes: 'any', type: 'image/svg+xml' }] })); }
    if (p === '/icon.svg') { res.writeHead(200, { 'Content-Type': 'image/svg+xml' }); return res.end('<svg xmlns="http://www.w3.org/2000/svg" width="512" height="512"><rect width="512" height="512" fill="#0f3d4c"/><text x="256" y="345" font-size="260" font-family="sans-serif" text-anchor="middle" fill="#fff">W</text></svg>'); }
    const token = (req.headers.cookie || '').match(/wf=([a-f0-9]+)/)?.[1];
    const me = db.users.find(u => u.id === sessions.get(token) && u.active);

    if (p === '/api/login' && req.method === 'POST') {
      const { username, password } = await body(req);
      const name = String(username || '').trim().toLowerCase();
      const f = fails.get(name) || { n: 0, until: 0 };
      if (f.until > Date.now()) return json(res, 429, { error: 'Too many tries. Wait 5 minutes.' });
      const u = db.users.find(x => x.username === name && x.active);
      if (!u || hash(password, u.salt) !== u.hash) {
        f.n++; if (f.n >= 8) { f.until = Date.now() + 3e5; f.n = 0; }
        fails.set(name, f);
        return json(res, 401, { error: 'Wrong username or password.' });
      }
      fails.delete(name);
      const t = uid(); sessions.set(t, u.id);
      const secure = req.headers['x-forwarded-proto'] === 'https' ? '; Secure' : '';
      return json(res, 200, {}, { 'Set-Cookie': `wf=${t}; HttpOnly; SameSite=Strict; Path=/; Max-Age=604800${secure}` });
    }
    if (!me) return json(res, 401, { error: 'Please log in.' });

    if (p === '/api/events') {
      res.writeHead(200, { 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-cache', 'X-Accel-Buffering': 'no' });
      if (!streams.has(me.id)) streams.set(me.id, new Set());
      streams.get(me.id).add(res); broadcast();
      const ping = setInterval(() => res.write(': ping\n\n'), 25000);
      return res.on('close', () => { clearInterval(ping); streams.get(me.id).delete(res); broadcast(); });
    }
    if (p === '/api/state') {
      const last = {};
      db.messages.forEach(m => { if (m.from !== me.id && canSee(me, m.chat)) last[m.chat] = m.at; });
      return json(res, 200, {
        me: { id: me.id, name: me.name, admin: me.admin }, last,
        users: db.users.map(u => ({ id: u.id, name: u.name, username: u.username, active: u.active, online: !!streams.get(u.id)?.size })),
        groups: db.groups.filter(g => me.admin || g.members.includes(me.id))
      });
    }
    if (p === '/api/messages') {
      const chat = url.searchParams.get('chat');
      if (!canSee(me, chat)) return json(res, 403, { error: 'Not allowed.' });
      return json(res, 200, db.messages.filter(m => m.chat === chat).slice(-200));
    }
    if (p.startsWith('/api/file/')) {
      const m = db.messages.find(x => x.file?.id === p.slice(10));
      if (!m || !canSee(me, m.chat)) return json(res, 404, { error: 'Not found.' });
      res.writeHead(200, { 'Content-Type': 'application/octet-stream', 'Content-Disposition': `attachment; filename*=UTF-8''${encodeURIComponent(m.file.name)}` });
      return fs.createReadStream(path.join(FILES, m.file.id)).pipe(res);
    }
    if (req.method !== 'POST') return json(res, 404, { error: 'Not found.' });
    const d = await body(req);
    if (p === '/api/logout') { sessions.delete(token); return json(res, 200, {}); }
    if (p === '/api/send') {
      const text = String(d.text || '').trim().slice(0, 5000);
      if (!canSee(me, d.chat) || (!text && !d.file)) return json(res, 400, { error: 'Message not sent.' });
      const msg = { id: uid(), chat: d.chat, from: me.id, text, at: Date.now() };
      if (d.file) {
        const buf = Buffer.from(String(d.file.data), 'base64');
        if (buf.length > 5e6) return json(res, 400, { error: 'File must be under 5 MB.' });
        msg.file = { id: uid(), name: String(d.file.name).slice(0, 150) };
        fs.writeFileSync(path.join(FILES, msg.file.id), buf);
      }
      db.messages.push(msg); save(); broadcast(); return json(res, 200, {});
    }
    if (!me.admin) return json(res, 403, { error: 'Admin only.' });
    if (p === '/api/admin/user') { // new username creates; existing username resets the password
      const username = String(d.username || '').trim().toLowerCase();
      if (!/^[a-z0-9._-]{3,30}$/.test(username) || String(d.password || '').length < 8)
        return json(res, 400, { error: 'Username: 3+ letters or numbers. Password: 8+ characters.' });
      let u = db.users.find(x => x.username === username);
      if (!u) db.users.push(u = { id: uid(), username, admin: false, name: username });
      else kick(u.id);
      u.name = String(d.name || u.name).slice(0, 60); u.active = true; setPassword(u, d.password);
    } else if (p === '/api/admin/disable') {
      const u = db.users.find(x => x.id === d.id && !x.admin);
      if (u) { u.active = false; db.groups.forEach(g => g.members = g.members.filter(i => i !== u.id)); kick(u.id); }
    } else if (p === '/api/admin/group') { // same name updates the members
      const name = String(d.name || '').trim().slice(0, 60);
      if (!name) return json(res, 400, { error: 'Enter a group name.' });
      let g = db.groups.find(x => x.name.toLowerCase() === name.toLowerCase());
      if (!g) db.groups.push(g = { id: uid(), name });
      g.members = [...new Set([me.id, ...(d.members || [])])];
    } else return json(res, 404, { error: 'Not found.' });
    save(); broadcast(); json(res, 200, {});
  } catch (e) { console.error(e); if (!res.headersSent) json(res, 400, { error: 'Request failed.' }); }
}).listen(PORT, () => console.log(`Winflow is running: http://localhost:${PORT}`));
