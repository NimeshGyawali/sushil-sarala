#!/usr/bin/env python3
"""Wedding invitation server: serves the card and a login-protected guest register.
Standard library only. SQLite database. Listens on 127.0.0.1:8080 behind Caddy (HTTPS)."""
import hashlib, hmac, http.server, json, os, secrets, sqlite3, threading, time, urllib.parse
from datetime import datetime, timezone, timedelta

ROOT = os.path.dirname(os.path.abspath(__file__))
DB = os.environ.get('INVITE_DB', os.path.join(ROOT, 'invite.db'))
NPT = timezone(timedelta(hours=5, minutes=45))
SESSION_DAYS = 30
lock = threading.Lock()

def db():
    c = sqlite3.connect(DB, timeout=10)
    c.row_factory = sqlite3.Row
    return c

def init():
    with db() as c:
        c.executescript('''
        PRAGMA journal_mode=WAL;
        CREATE TABLE IF NOT EXISTS users(username TEXT PRIMARY KEY, salt TEXT, pw TEXT, role TEXT, created TEXT);
        CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY, username TEXT, expires REAL);
        CREATE TABLE IF NOT EXISTS invites(token TEXT PRIMARY KEY, username TEXT, role TEXT, expires REAL, created_by TEXT);
        CREATE TABLE IF NOT EXISTS guests(id TEXT PRIMARY KEY, t TEXT, n TEXT, p INTEGER, sent TEXT, via TEXT, sent_by TEXT,
            added_by TEXT, at TEXT, ms REAL, updated_by TEXT, updated_at TEXT);
        CREATE TABLE IF NOT EXISTS log(id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, username TEXT, action TEXT, detail TEXT);
        CREATE TABLE IF NOT EXISTS settings(k TEXT PRIMARY KEY, v TEXT);
        ''')

def now():
    return datetime.now(NPT).strftime('%Y-%m-%d %H:%M')

def hashpw(pw, salt):
    return hashlib.scrypt(pw.encode(), salt=bytes.fromhex(salt), n=2**14, r=8, p=1, maxmem=64 * 1024 * 1024).hex()

def log(c, user, action, detail=''):
    c.execute('INSERT INTO log(ts,username,action,detail) VALUES(?,?,?,?)', (now(), user, action, detail[:300]))

TITLES = {'m', 'f', 'b', 'u', 'c'}
VIA = {'wa', 'ms', 'cp', 'sh'}
FAILS = {}

def clean_name(s):
    s = ' '.join(str(s or '').split())
    return s[:120]

def valid_user(u):
    return 2 <= len(u) <= 32 and all(ch.isalnum() or ch in '._-' for ch in u)

class H(http.server.BaseHTTPRequestHandler):
    server_version = 'invite'
    def log_message(self, *a):
        pass

    # ---------- helpers
    def send(self, code, body=b'', ctype='application/json; charset=utf-8', extra=None):
        if isinstance(body, (dict, list)):
            body = json.dumps(body, ensure_ascii=False).encode()
        elif isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header('Content-Type', ctype)
        self.send_header('Content-Length', str(len(body)))
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('Referrer-Policy', 'no-referrer')
        if ctype.startswith('application/json'):
            self.send_header('Cache-Control', 'no-store')
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != 'HEAD':
            self.wfile.write(body)

    def body(self):
        n = int(self.headers.get('Content-Length') or 0)
        if n > 2_000_000:
            raise ValueError('too large')
        raw = self.rfile.read(n) if n else b'{}'
        return json.loads(raw or b'{}')

    def ip(self):
        return (self.headers.get('X-Forwarded-For') or self.client_address[0]).split(',')[0].strip()

    def user(self, c):
        ck = self.headers.get('Cookie') or ''
        tok = None
        for part in ck.split(';'):
            k, _, v = part.strip().partition('=')
            if k == 'sid':
                tok = v
        if not tok:
            return None
        r = c.execute('SELECT u.username, u.role FROM sessions s JOIN users u ON u.username=s.username WHERE s.token=? AND s.expires>?',
                      (tok, time.time())).fetchone()
        return dict(r) if r else None

    def same_origin(self):
        o = self.headers.get('Origin')
        if not o:
            return True
        return urllib.parse.urlparse(o).netloc == self.headers.get('Host')

    def set_session(self, c, username):
        tok = secrets.token_urlsafe(32)
        c.execute('INSERT INTO sessions VALUES(?,?,?)', (tok, username, time.time() + SESSION_DAYS * 86400))
        return {'Set-Cookie': f'sid={tok}; Path=/; Max-Age={SESSION_DAYS*86400}; HttpOnly; Secure; SameSite=Lax'}

    # ---------- static
    def static(self, path):
        files = {'/': ('index.html', 'text/html; charset=utf-8', 'no-cache'),
                 '/index.html': ('index.html', 'text/html; charset=utf-8', 'no-cache'),
                 '/preview.jpg': ('preview.jpg', 'image/jpeg', 'public, max-age=86400'),
                 '/favicon.ico': ('favicon.ico', 'image/x-icon', 'public, max-age=86400'),
                 '/icon-512.png': ('icon-512.png', 'image/png', 'public, max-age=86400'),
                 '/apple-touch-icon.png': ('apple-touch-icon.png', 'image/png', 'public, max-age=86400'),
                 '/robots.txt': ('robots.txt', 'text/plain; charset=utf-8', 'public, max-age=86400')}
        if path not in files:
            return self.send(404, {'error': 'not found'})
        name, ctype, cache = files[path]
        with open(os.path.join(ROOT, name), 'rb') as f:
            data = f.read()
        self.send(200, data, ctype, {'Cache-Control': cache})

    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        path = urllib.parse.urlparse(self.path).path
        if not path.startswith('/api/'):
            return self.static(path)
        self.api('GET', path)

    def do_POST(self):
        self.api('POST', urllib.parse.urlparse(self.path).path)

    def do_PATCH(self):
        self.api('PATCH', urllib.parse.urlparse(self.path).path)

    def do_DELETE(self):
        self.api('DELETE', urllib.parse.urlparse(self.path).path)

    # ---------- api
    def api(self, m, path):
        if m != 'GET' and not self.same_origin():
            return self.send(403, {'error': 'origin'})
        try:
            data = self.body() if m in ('POST', 'PATCH') else {}
        except Exception:
            return self.send(400, {'error': 'bad json'})
        with lock, db() as c:
            try:
                return self.route(c, m, path, data)
            except Exception as e:
                c.rollback()
                return self.send(500, {'error': 'server', 'detail': str(e)[:200]})

    def route(self, c, m, path, d):
        parts = path.strip('/').split('/')[1:]
        nusers = c.execute('SELECT COUNT(*) FROM users').fetchone()[0]

        if parts == ['status'] and m == 'GET':
            u = self.user(c)
            return self.send(200, {'needsSetup': nusers == 0, 'user': u})

        if parts == ['setup'] and m == 'POST':
            if nusers:
                return self.send(403, {'error': 'already set up'})
            tf = os.path.join(os.path.dirname(DB), 'setup-token')
            try:
                want = open(tf).read().strip()
            except OSError:
                want = ''
            if not want or not hmac.compare_digest(want, str(d.get('token') or '')):
                return self.send(403, {'error': 'setup link'})
            u, pw = clean_name(d.get('username')).lower(), str(d.get('password') or '')
            if not valid_user(u) or len(pw) < 8:
                return self.send(400, {'error': 'invalid'})
            salt = secrets.token_hex(16)
            c.execute('INSERT INTO users VALUES(?,?,?,?,?)', (u, salt, hashpw(pw, salt), 'admin', now()))
            log(c, u, 'setup', 'admin account created')
            try:
                os.remove(tf)
            except OSError:
                pass
            return self.send(200, {'ok': True, 'user': {'username': u, 'role': 'admin'}}, extra=self.set_session(c, u))

        if parts == ['login'] and m == 'POST':
            ip = self.ip()
            fails = [t for t in FAILS.get(ip, []) if t > time.time() - 900]
            FAILS[ip] = fails
            if len(fails) >= 10:
                return self.send(429, {'error': 'too many attempts'})
            u, pw = clean_name(d.get('username')).lower(), str(d.get('password') or '')
            r = c.execute('SELECT * FROM users WHERE username=?', (u,)).fetchone()
            if not r or not hmac.compare_digest(hashpw(pw, r['salt']), r['pw']):
                fails.append(time.time())
                return self.send(401, {'error': 'wrong'})
            log(c, u, 'login', ip)
            return self.send(200, {'ok': True, 'user': {'username': u, 'role': r['role']}}, extra=self.set_session(c, u))

        if parts == ['invite'] and m == 'GET':
            tok = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query).get('t', [''])[0]
            r = c.execute('SELECT username FROM invites WHERE token=? AND expires>?', (tok, time.time())).fetchone()
            return self.send(200 if r else 404, {'username': r['username']} if r else {'error': 'expired'})

        if parts == ['invite'] and m == 'POST':
            tok, pw = str(d.get('token') or ''), str(d.get('password') or '')
            r = c.execute('SELECT * FROM invites WHERE token=? AND expires>?', (tok, time.time())).fetchone()
            if not r:
                return self.send(404, {'error': 'expired'})
            if len(pw) < 8:
                return self.send(400, {'error': 'short'})
            if c.execute('SELECT 1 FROM users WHERE username=?', (r['username'],)).fetchone():
                return self.send(409, {'error': 'exists'})
            salt = secrets.token_hex(16)
            c.execute('INSERT INTO users VALUES(?,?,?,?,?)', (r['username'], salt, hashpw(pw, salt), r['role'], now()))
            c.execute('DELETE FROM invites WHERE token=?', (tok,))
            log(c, r['username'], 'joined', 'invited by ' + r['created_by'])
            return self.send(200, {'ok': True, 'user': {'username': r['username'], 'role': r['role']}}, extra=self.set_session(c, r['username']))

        me = self.user(c)
        if not me:
            return self.send(401, {'error': 'login'})
        un = me['username']

        if parts == ['logout'] and m == 'POST':
            ck = self.headers.get('Cookie') or ''
            for part in ck.split(';'):
                k, _, v = part.strip().partition('=')
                if k == 'sid':
                    c.execute('DELETE FROM sessions WHERE token=?', (v,))
            return self.send(200, {'ok': True}, extra={'Set-Cookie': 'sid=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax'})

        if parts == ['password'] and m == 'POST':
            old, new = str(d.get('old') or ''), str(d.get('new') or '')
            r = c.execute('SELECT * FROM users WHERE username=?', (un,)).fetchone()
            if not hmac.compare_digest(hashpw(old, r['salt']), r['pw']):
                return self.send(401, {'error': 'wrong'})
            if len(new) < 8:
                return self.send(400, {'error': 'short'})
            salt = secrets.token_hex(16)
            c.execute('UPDATE users SET salt=?, pw=? WHERE username=?', (salt, hashpw(new, salt), un))
            log(c, un, 'password', '')
            return self.send(200, {'ok': True})

        if parts == ['guests'] and m == 'GET':
            rows = [dict(r) for r in c.execute('SELECT * FROM guests ORDER BY ms')]
            s = {r['k']: json.loads(r['v']) for r in c.execute('SELECT * FROM settings')}
            return self.send(200, {'guests': rows, 'settings': s, 'me': me})

        if parts == ['guests'] and m == 'POST':
            out, dup = [], 0
            existing = {(r['t'], r['n']) for r in c.execute('SELECT t,n FROM guests')}
            base = time.time() * 1000
            for i, g in enumerate((d.get('guests') or [])[:500]):
                t, n = g.get('t'), clean_name(g.get('n'))
                if t not in TITLES or not n:
                    continue
                if (t, n) in existing:
                    dup += 1
                    continue
                existing.add((t, n))
                row = {'id': secrets.token_hex(6), 't': t, 'n': n, 'p': max(1, min(30, int(g.get('p') or 1))),
                       'sent': str(g.get('sent') or '')[:20], 'via': g.get('via') if g.get('via') in VIA else '',
                       'sent_by': un if g.get('sent') else '', 'added_by': un, 'at': now(), 'ms': base + i,
                       'updated_by': un, 'updated_at': now()}
                c.execute('INSERT INTO guests VALUES(:id,:t,:n,:p,:sent,:via,:sent_by,:added_by,:at,:ms,:updated_by,:updated_at)', row)
                out.append(row)
            if out:
                log(c, un, 'add', f'{len(out)} guests: ' + ', '.join(r['n'] for r in out[:10]))
            return self.send(200, {'added': out, 'dup': dup})

        if len(parts) == 2 and parts[0] == 'guests':
            gid = parts[1]
            g = c.execute('SELECT * FROM guests WHERE id=?', (gid,)).fetchone()
            if not g:
                return self.send(404, {'error': 'gone'})
            if m == 'DELETE':
                c.execute('DELETE FROM guests WHERE id=?', (gid,))
                log(c, un, 'delete', g['n'])
                return self.send(200, {'ok': True})
            if m == 'PATCH':
                ch = {}
                if 't' in d and d['t'] in TITLES:
                    ch['t'] = d['t']
                if 'n' in d and clean_name(d['n']):
                    ch['n'] = clean_name(d['n'])
                if 'p' in d:
                    ch['p'] = max(1, min(30, int(d['p'] or 1)))
                if 'via' in d:
                    if d['via'] in VIA:
                        ch.update(sent=now(), via=d['via'], sent_by=un)
                    else:
                        ch.update(sent='', via='', sent_by='')
                if ('n' in ch and ch['n'] != g['n']) or ('t' in ch and ch['t'] != g['t']):
                    if g['sent'] and 'via' not in d:
                        ch.update(sent='', via='', sent_by='')
                ch.update(updated_by=un, updated_at=now())
                c.execute('UPDATE guests SET ' + ','.join(f'{k}=?' for k in ch) + ' WHERE id=?', (*ch.values(), gid))
                what = 'sent via ' + d['via'] if d.get('via') in VIA else ('unsent' if 'via' in d else 'edit')
                log(c, un, what, g['n'] + (' → ' + ch['n'] if 'n' in ch and ch['n'] != g['n'] else ''))
                return self.send(200, dict(c.execute('SELECT * FROM guests WHERE id=?', (gid,)).fetchone()))

        if parts == ['settings'] and m == 'POST':
            for k in ('pd', 'deft'):
                if k in d:
                    c.execute('INSERT OR REPLACE INTO settings VALUES(?,?)', (k, json.dumps(d[k])))
            return self.send(200, {'ok': True})

        if parts == ['log'] and m == 'GET':
            rows = [dict(r) for r in c.execute('SELECT ts,username,action,detail FROM log ORDER BY id DESC LIMIT 300')]
            return self.send(200, {'log': rows})

        # ----- admin only
        if me['role'] != 'admin':
            return self.send(403, {'error': 'admin only'})
        if parts == ['users'] and m == 'GET':
            us = [dict(r) for r in c.execute('SELECT username, role, created FROM users ORDER BY created')]
            inv = [dict(r) for r in c.execute('SELECT token, username, role, expires FROM invites WHERE expires>?', (time.time(),))]
            return self.send(200, {'users': us, 'invites': inv})
        if parts == ['users'] and m == 'POST':
            u = clean_name(d.get('username')).lower()
            role = 'admin' if d.get('role') == 'admin' else 'sender'
            if not valid_user(u):
                return self.send(400, {'error': 'invalid'})
            if c.execute('SELECT 1 FROM users WHERE username=?', (u,)).fetchone():
                return self.send(409, {'error': 'exists'})
            tok = secrets.token_urlsafe(24)
            c.execute('DELETE FROM invites WHERE username=?', (u,))
            c.execute('INSERT INTO invites VALUES(?,?,?,?,?)', (tok, u, role, time.time() + 7 * 86400, un))
            log(c, un, 'invite user', u)
            return self.send(200, {'token': tok, 'username': u})
        if len(parts) == 2 and parts[0] == 'users' and m == 'DELETE':
            u = parts[1]
            if u == un:
                return self.send(400, {'error': 'self'})
            c.execute('DELETE FROM users WHERE username=?', (u,))
            c.execute('DELETE FROM sessions WHERE username=?', (u,))
            c.execute('DELETE FROM invites WHERE username=?', (u,))
            log(c, un, 'remove user', u)
            return self.send(200, {'ok': True})
        return self.send(404, {'error': 'not found'})

if __name__ == '__main__':
    init()
    tf = os.path.join(os.path.dirname(DB), 'setup-token')
    with db() as c:
        if not c.execute('SELECT COUNT(*) FROM users').fetchone()[0] and not os.path.exists(tf):
            with open(tf, 'w') as f:
                f.write(secrets.token_urlsafe(18))
            os.chmod(tf, 0o600)
    srv = http.server.ThreadingHTTPServer(('127.0.0.1', int(os.environ.get('PORT', '8080'))), H)
    srv.serve_forever()
