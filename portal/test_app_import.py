"""Importa o aplicativo Flask completo (app.py) com banco SQLite temporário e chaves fictícias e confere
que /login segue respondendo 200 com o portal desligado, ligado e com falha de configuração ou de banco.
Não usa instance/web.db nem credenciais reais. É ignorado se as dependências do app clínico não estiverem instaladas."""
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
PG_URL = os.environ.get('PORTAL_TEST_URL')

PROBE = r'''
import json, logging, io
stream = io.StringIO()
logging.basicConfig(stream=stream, level=logging.ERROR)
import app
c = app.app.test_client()
login = c.get('/login', base_url='https://www.example.org')
portal = c.get('/portal/entrar', base_url='https://www.example.org')
print(json.dumps({'login': login.status_code, 'portal': portal.status_code,
                  'link': '/portal/' in login.get_data(as_text=True),
                  'stage_text': 'homologação' in login.get_data(as_text=True),
                  'log': stream.getvalue()[-500:]}))
'''


def deps_available():
    try:
        import flask_sqlalchemy, flask_migrate, google_auth_oauthlib, mercadopago, cryptography  # noqa: F401
        return True
    except ImportError:
        return False


@unittest.skipUnless(deps_available(), 'Dependências do app clínico não instaladas neste ambiente')
class FullApp(unittest.TestCase):
    def run_app(self, **extra):
        from cryptography.fernet import Fernet
        with tempfile.TemporaryDirectory() as folder:
            env = {k: v for k, v in os.environ.items()
                   if not k.startswith(('PORTAL_', 'RAFAH_PORTAL', 'DATABASE_URL', 'APP_SECRET'))}
            env.update(DATABASE_URL=f'sqlite:///{folder}/clinico-teste.db', FILE_ENC_KEY=Fernet.generate_key().decode(),
                       MERCADO_PAGO_ACCESS_TOKEN='ficticio-teste', APP_SECRET_KEY='app-' + 'k' * 40, FLASK_DEBUG='0')
            env.update(extra)
            out = subprocess.run([sys.executable, '-c', PROBE], cwd=ROOT, env=env, capture_output=True, text=True, timeout=90)
            self.assertEqual(out.returncode, 0, out.stderr[-2000:])
            return json.loads(out.stdout.strip().splitlines()[-1])

    def test_disabled_by_default(self):
        r = self.run_app()
        self.assertEqual((r['login'], r['portal'], r['link']), (200, 404, False))

    def test_production_bad_config_keeps_login(self):
        r = self.run_app(RAFAH_PORTAL_MODE='production', PORTAL_SECRET='curto',
                         PORTAL_DATABASE_URL='postgresql://u@127.0.0.1:1/portal', PORTAL_BASE_URL='https://www.example.org/portal')
        self.assertEqual((r['login'], r['portal'], r['link']), (200, 404, False))
        self.assertIn('Portal institucional desativado', r['log'])
        self.assertNotIn('curto', r['log'])

    def test_production_database_down_keeps_login(self):
        r = self.run_app(RAFAH_PORTAL_MODE='production', PORTAL_SECRET='p' * 48,
                         PORTAL_DATABASE_URL='postgresql://u@127.0.0.1:1/portal', PORTAL_BASE_URL='https://www.example.org/portal')
        self.assertEqual((r['login'], r['portal'], r['link']), (200, 404, False))

    def test_same_secret_refused(self):
        r = self.run_app(RAFAH_PORTAL_STAGE='1', PORTAL_SECRET='app-' + 'k' * 40,
                         PORTAL_DATABASE_URL='postgresql://u@127.0.0.1:1/portal')
        self.assertEqual((r['login'], r['portal']), (200, 404))

    @unittest.skipUnless(PG_URL, 'PORTAL_TEST_URL não definido')
    def test_enabled_with_database(self):
        from testkit import drop_pg
        from portal.portal import create_app
        drop_pg(PG_URL)
        try:
            app = create_app(dict(SECRET_KEY='p' * 48, DATABASE=PG_URL))
            r = app.test_cli_runner().invoke(args=['init-portal', 'admin@example.org', '--password', 'ficticio-teste-123'])
            self.assertEqual(r.exit_code, 0, r.output)
            common = dict(PORTAL_SECRET='p' * 48, PORTAL_DATABASE_URL=PG_URL, PORTAL_BASE_URL='https://www.example.org/portal')
            r = self.run_app(RAFAH_PORTAL_MODE='production', **common)
            self.assertEqual((r['login'], r['portal'], r['link'], r['stage_text']), (200, 200, True, False), r['log'])
            r = self.run_app(RAFAH_PORTAL_STAGE='1', **common)
            self.assertEqual((r['login'], r['portal'], r['link'], r['stage_text']), (200, 200, True, True), r['log'])
        finally:
            drop_pg(PG_URL)


if __name__ == '__main__':
    unittest.main()
