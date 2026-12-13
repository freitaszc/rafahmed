"""Apoio aos testes do portal. Somente dados sintéticos (example.org) e banco descartável."""
import os
import re
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from portal.portal import create_app  # noqa: E402
from portal import security  # noqa: E402

PWD = 'ficticio-teste-123'
PG_URL = os.environ.get('PORTAL_TEST_URL')


def drop_pg(url):
    import psycopg2
    conn = psycopg2.connect(url)
    conn.autocommit = True
    conn.cursor().execute('DROP SCHEMA IF EXISTS rafah_portal CASCADE')
    conn.close()


class PortalCase(unittest.TestCase):
    """Cada teste recebe um banco novo: SQLite temporário ou, com PORTAL_TEST_URL, o esquema rafah_portal recriado."""
    config = {}
    totp = True

    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.path = PG_URL or self.folder.name + '/test.db'
        if PG_URL:
            drop_pg(PG_URL)
        cfg = dict(TESTING=True, SECRET_KEY='x' * 48, DATABASE=self.path, SESSION_COOKIE_SECURE=False,
                   REQUIRE_TOTP=self.totp, BASE_URL='https://portal.example.org/portal', MAIL_BACKEND='dryrun')
        self.clock = [__import__('time').time()]
        cfg['TOTP_CLOCK'] = lambda: self.clock[0]
        cfg.update(self.config)
        self.app = create_app(cfg)
        r = self.cli('init-portal', 'admin@example.org', '--password', PWD)
        self.assertEqual(r.exit_code, 0, r.output)
        self.secrets = {}

    def tearDown(self):
        if PG_URL:
            drop_pg(PG_URL)
        self.folder.cleanup()

    def cli(self, *args):
        return self.app.test_cli_runner().invoke(args=list(args))

    def sql(self, query, *args):
        with self.app.connect() as c:
            return c.execute(query, args).fetchall()

    def post(self, c, url, status=302, files=None, **data):
        with c.session_transaction() as s:
            data.setdefault('csrf', s.get('csrf', ''))
        if files:
            data.update(files)
        r = c.post('/' + url.lstrip('/'), data=data)
        if status is not None:
            self.assertEqual(r.status_code, status, (url, r.status_code, r.get_data(as_text=True)[-400:]))
        return r

    def page(self, c, url='/'):
        return c.get(url).get_data(as_text=True)

    def code_for(self, email, offset=0):
        return security.totp(self.secrets[email], self.clock[0] + offset)

    def login(self, c, email, password=PWD, expect=302):
        c.get('/entrar')
        r = self.post(c, 'entrar', expect, email=email, password=password)
        if r.status_code == 302 and r.headers['Location'].endswith('/verificar'):
            page = self.page(c, '/verificar')
            m = re.search(r'Chave: <code>([A-Z2-7]+)</code>', page)
            if m:
                self.secrets[email] = m[1]
            self.clock[0] += 30  # relógio simulado: cada login usa um passo TOTP novo
            self.post(c, 'verificar', code=security.totp(self.secrets[email], self.clock[0]))
        return r

    def client(self, email=None):
        c = self.app.test_client()
        if email:
            self.login(c, email)
        return c

    def invite(self, c, role, org, name, **extra):
        email = name.lower() + '@example.org'
        html = self.post(c, 'convidar', 200, email=email, org=org or '', role=role, **extra).get_data(as_text=True)
        code = re.search('<code>(.*?)</code>', html)[1]
        new = self.app.test_client()
        new.get('/ativar')
        self.post(new, 'ativar', email=email, name=name, code=code, password=PWD)
        self.login(new, email)
        return new
