"""Bloco 03: modo de produção, migrações, sessões, tentativas, recuperação de senha e segundo fator."""
import os
import re
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from testkit import PortalCase, PWD, PG_URL, create_app
from portal import security, migrations
from portal.config import check, mode_from_env, same_database


class Totp(unittest.TestCase):
    def test_rfc6238_vector(self):
        import base64
        secret = base64.b32encode(b'12345678901234567890').decode()
        self.assertEqual(security.hotp(base64.b32decode(secret), 59 // 30, digits=8), '94287082')
        self.assertEqual(security.totp(secret, 1111111109)[-6:], '081804')

    def test_replay_and_window(self):
        secret = security.new_totp_secret()
        code = security.totp(secret, 1000)
        step = security.verify_totp(secret, code, 0, at=1000)
        self.assertTrue(step)
        self.assertIsNone(security.verify_totp(secret, code, step, at=1000))
        self.assertIsNone(security.verify_totp(secret, code, 0, at=1000 + 120))
        self.assertIsNone(security.verify_totp(secret, 'abcdef', 0, at=1000))


class Config(unittest.TestCase):
    good = {'PORTAL_DATABASE_URL': 'postgresql://portal:x@db.example.org/portal',
            'DATABASE_URL': 'postgresql://app:y@db.example.org/clinico',
            'PORTAL_SECRET': 'p' * 40, 'APP_SECRET_KEY': 'a' * 40,
            'PORTAL_BASE_URL': 'https://www.example.org/portal'}

    def test_default_off(self):
        self.assertIsNone(mode_from_env({}))
        self.assertEqual(mode_from_env({'RAFAH_PORTAL_STAGE': '1'}), 'stage')
        self.assertEqual(mode_from_env({'RAFAH_PORTAL_MODE': 'production'}), 'production')
        with self.assertRaises(RuntimeError):
            mode_from_env({'RAFAH_PORTAL_MODE': 'production', 'RAFAH_PORTAL_STAGE': '1'})
        with self.assertRaises(RuntimeError):
            mode_from_env({'RAFAH_PORTAL_MODE': 'demo'})

    def test_production_validation(self):
        self.assertEqual(check('production', self.good, host_secret='a' * 40), [])
        bad = [dict(PORTAL_DATABASE_URL='sqlite:///x.db'),
               dict(PORTAL_DATABASE_URL='postgres://outro:z@DB.example.org:5432/clinico'),
               dict(PORTAL_SECRET='curto'),
               dict(PORTAL_SECRET='a' * 40),
               dict(PORTAL_BASE_URL='http://www.example.org/portal'),
               dict(FLASK_DEBUG='1'),
               dict(PORTAL_MAIL_BACKEND='smtp'),
               dict(PORTAL_SURVEY_ENABLED='1')]
        for change in bad:
            env = dict(self.good, **change)
            self.assertTrue(check('production', env, host_secret='a' * 40), change)
        self.assertTrue(check('production', self.good, host_secret='a' * 40, host_debug=True))
        self.assertTrue(same_database('postgresql://a@h/db', 'postgres://b:c@H:5432/db'))
        self.assertFalse(same_database('postgresql://a@h/db1', 'postgresql://a@h/db2'))

    def test_production_app_refuses_unsafe(self):
        base = dict(SECRET_KEY='x' * 48, PORTAL_MODE='production', DATABASE='postgresql://example.invalid/x',
                    BASE_URL='https://example.org/portal')
        for change in (dict(TESTING=True), dict(REQUIRE_TOTP=False), dict(SESSION_COOKIE_SECURE=False),
                       dict(DATABASE='/tmp/x.db'), dict(BASE_URL='http://example.org/portal')):
            with self.assertRaises(RuntimeError, msg=change):
                create_app(dict(base, **change))
        app = create_app(base)
        self.assertFalse(app.debug)
        c = app.test_client()
        r = c.get('/entrar', base_url='http://example.org')
        self.assertEqual(r.status_code, 301)
        self.assertTrue(r.headers['Location'].startswith('https://'))


class Migrations(unittest.TestCase):
    def test_adopts_legacy_database(self):
        legacy = """CREATE TABLE org(id INTEGER PRIMARY KEY,name TEXT NOT NULL UNIQUE COLLATE NOCASE,kind TEXT NOT NULL);
CREATE TABLE account(id INTEGER PRIMARY KEY,name TEXT NOT NULL,email TEXT UNIQUE NOT NULL,password TEXT NOT NULL,role TEXT NOT NULL,
 org INTEGER REFERENCES org,active INTEGER DEFAULT 1,version INTEGER DEFAULT 1);
INSERT INTO org(name,kind) VALUES('Empresa fictícia','Empresa');
INSERT INTO account(name,email,password,role) VALUES('Adm','adm@example.org','hash','admin');"""
        with tempfile.TemporaryDirectory() as folder:
            path = folder + '/legacy.db'
            with sqlite3.connect(path) as c:
                c.executescript(legacy)
            app = create_app(dict(TESTING=True, SECRET_KEY='x' * 48, DATABASE=path))
            r = app.test_cli_runner().invoke(args=['portal-status'])
            self.assertNotEqual(r.exit_code, 0)
            r = app.test_cli_runner().invoke(args=['migrate-portal'])
            self.assertEqual(r.exit_code, 0, r.output)
            r2 = app.test_cli_runner().invoke(args=['migrate-portal'])
            self.assertNotIn('aplicada', r2.output)
            self.assertEqual(app.test_cli_runner().invoke(args=['portal-status']).exit_code, 0)
            with app.connect() as c:
                self.assertEqual(migrations.current(c), migrations.LATEST)
                self.assertEqual(c.execute('SELECT name FROM org').fetchone()[0], 'Empresa fictícia')
                self.assertEqual(c.execute('SELECT count(*) FROM account').fetchone()[0], 1)


    def test_backfill_legacy_schedule(self):
        with tempfile.TemporaryDirectory() as folder:
            app = create_app(dict(TESTING=True, SECRET_KEY='x' * 48, DATABASE=folder + '/v1.db'))
            with app.connect() as c:
                migrations.upgrade(c, target=1, log=lambda m: None)
                c.execute("INSERT INTO org(name,kind) VALUES('Empresa fictícia','Empresa')")
                c.execute("INSERT INTO account(name,email,password,role) VALUES('Prof','p@example.org','h','staff')")
                c.execute("INSERT INTO account(name,email,password,role,org) VALUES('Part','m@example.org','h','member',1)")
                c.execute("INSERT INTO ticket(owner,org,kind,service,state,staff,slot) VALUES(2,1,'individual','Psicologia','Agendado',1,'2099-10-03 10:00')")
            with app.connect() as c:
                self.assertEqual(migrations.upgrade(c, log=lambda m: None), migrations.LATEST)
                row = c.execute('SELECT staff,starts,ends,active FROM assignment').fetchone()
                self.assertEqual((row[0], row[2] - row[1], row[3]), (1, 3600, 1))
                self.assertEqual(c.execute('SELECT state FROM ticket_event').fetchone()[0], 'Agendado')


class Auth(PortalCase):
    def test_privileged_requires_totp(self):
        c = self.app.test_client()
        c.get('/entrar')
        r = self.post(c, 'entrar', email='admin@example.org', password=PWD)
        self.assertTrue(r.headers['Location'].endswith('/verificar'))
        self.assertEqual(c.get('/').status_code, 302)  # sem segundo fator não há sessão
        page = self.page(c, '/verificar')
        secret = re.search(r'Chave: <code>([A-Z2-7]+)</code>', page)[1]
        self.post(c, 'verificar', 200, code='000000')
        self.clock[0] += 30
        code = security.totp(secret, self.clock[0])
        self.post(c, 'verificar', code=code)
        self.assertIn('Olá', self.page(c))
        self.assertTrue(self.sql("SELECT totp FROM account WHERE email='admin@example.org'")[0][0])
        # O mesmo código não serve em outro acesso (reutilização).
        d = self.app.test_client()
        d.get('/entrar')
        self.post(d, 'entrar', email='admin@example.org', password=PWD)
        self.assertNotIn('Chave:', self.page(d, '/verificar'))
        self.post(d, 'verificar', 200, code=code)
        self.assertEqual(d.get('/').status_code, 302)

    def test_totp_attempt_limit(self):
        c = self.client('admin@example.org')
        d = self.app.test_client()
        d.get('/entrar')
        self.post(d, 'entrar', email='admin@example.org', password=PWD)
        for _ in range(5):
            self.post(d, 'verificar', 200, code='000000')
        self.post(d, 'verificar', code=self.code_for('admin@example.org', 30))
        self.assertEqual(d.get('/').status_code, 302)
        self.assertIn('Olá', self.page(c))

    def test_login_rate_limit(self):
        c = self.app.test_client()
        c.get('/entrar')
        for _ in range(5):
            self.post(c, 'entrar', 200, email='admin@example.org', password='errada-errada')
        r = self.post(c, 'entrar', 429, email='admin@example.org', password=PWD)
        self.assertIn('Muitas tentativas', r.get_data(as_text=True))
        rows = self.sql('SELECT key FROM attempt')
        self.assertFalse([k for (k,) in rows if 'admin@' in k])  # chaves só como resumo

    def test_sessions_revocation_and_expiry(self):
        a = self.client('admin@example.org')
        b = self.client('admin@example.org')
        self.assertIn('Olá', self.page(b))
        self.post(a, 'sessoes')
        self.assertEqual(a.get('/').status_code, 302)
        self.assertEqual(b.get('/').status_code, 302)
        c = self.client('admin@example.org')
        with c.session_transaction() as s:
            s['at'] = s['at'] - 13 * 3600
        self.assertEqual(c.get('/').status_code, 302)

    def test_password_reset_single_use(self):
        c = self.app.test_client()
        c.get('/recuperar')
        self.post(c, 'recuperar', email='ninguem@example.org')
        self.assertEqual(self.sql("SELECT count(*) FROM message WHERE kind='reset'")[0][0], 0)
        self.post(c, 'recuperar', email='ADMIN@example.org')
        (body,), = self.sql("SELECT body FROM message WHERE kind='reset'")
        token = re.search(r'redefinir\?t=([\w-]+)', body)[1]
        self.assertTrue(body.startswith('Para criar') and 'https://portal.example.org/portal/redefinir' in body)
        self.assertFalse(self.sql('SELECT 1 FROM reset WHERE hash=?', token))  # só o resumo é salvo
        old = self.client('admin@example.org')
        self.post(c, 'redefinir', 400, t=token, password='nova-senha-ficticia', confirm='outra')
        self.post(c, 'redefinir', t=token, password='nova-senha-ficticia', confirm='nova-senha-ficticia')
        self.assertEqual(old.get('/').status_code, 302)  # sessões anteriores encerradas
        c.get('/redefinir')
        self.post(c, 'redefinir', 400, t=token, password='terceira-senha-x', confirm='terceira-senha-x')
        self.login(self.app.test_client(), 'admin@example.org', expect=200)  # senha antiga recusada
        d = self.app.test_client()
        self.login(d, 'admin@example.org', password='nova-senha-ficticia')
        self.assertIn('Olá', self.page(d))
        # Link vencido
        c.get('/recuperar')
        self.post(c, 'recuperar', email='admin@example.org')
        body = self.sql("SELECT body FROM message WHERE kind='reset' ORDER BY id DESC")[0][0]
        token = re.search(r'redefinir\?t=([\w-]+)', body)[1]
        with self.app.connect() as db:
            db.execute('UPDATE reset SET expires=0')
        self.post(c, 'redefinir', 400, t=token, password='nova-senha-ficticia2', confirm='nova-senha-ficticia2')

    def test_audit_has_no_sensitive_values(self):
        c = self.client('admin@example.org')
        self.login(self.app.test_client(), 'admin@example.org', password='errada-errada', expect=200)
        self.post(c, 'recuperar', email='admin@example.org')
        rows = self.sql('SELECT * FROM history')
        self.assertTrue(rows)
        text = repr([tuple(r) for r in rows])
        for value in ('admin@example.org', PWD, 'errada-errada'):
            self.assertNotIn(value, text)

    def test_cli_reset_totp(self):
        self.client('admin@example.org')
        r = self.cli('reset-totp', 'admin@example.org')
        self.assertEqual(r.exit_code, 0, r.output)
        self.assertIsNone(self.sql("SELECT totp FROM account")[0][0])


class Headers(PortalCase):
    def test_cookie_and_headers(self):
        app = create_app(dict(TESTING=True, SECRET_KEY='x' * 48, DATABASE=self.path))
        r = app.test_client().get('/entrar', base_url='https://example.org')
        cookie = r.headers.get('Set-Cookie', '')
        self.assertIn('Secure', cookie)
        self.assertIn('HttpOnly', cookie)
        self.assertIn('rafah_portal=', cookie)
        self.assertEqual(r.headers['Cache-Control'], 'no-store')
        self.assertIn("frame-ancestors 'none'", r.headers['Content-Security-Policy'])

    def test_csrf(self):
        c = self.app.test_client()
        c.get('/entrar')
        self.assertEqual(c.post('/entrar', data=dict(email='admin@example.org', password=PWD)).status_code, 403)


if __name__ == '__main__':
    unittest.main()
