import os
import unittest
from unittest.mock import patch
from flask import Flask
from pathlib import Path
import sys
if __package__:
    from .integration import mount
else:
    sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
    from portal.integration import mount

class Integration(unittest.TestCase):
    def test_disabled(self):
        host=Flask('legacy')
        with patch.dict(os.environ,{'RAFAH_PORTAL_STAGE':'0'}):
            self.assertIsNone(mount(host))
            self.assertEqual(host.test_client().get('/portal/').status_code,404)

    def test_route(self):
        host=Flask('legacy')
        host.add_url_rule('/login','login',lambda:'Original')
        env={'PORTAL_SECRET':'z'*48,'RAFAH_PORTAL_STAGE':'1','PORTAL_DATABASE_URL':'postgresql://example.invalid/test'}
        with patch.dict(os.environ,env):
            portal=mount(host)
            self.assertEqual(portal.config['SESSION_COOKIE_PATH'],'/portal')
            self.assertEqual(host.test_client().get('/login').text,'Original')
            with portal.test_request_context('/',environ_overrides={'SCRIPT_NAME':'/portal'}):
                from flask import url_for
                self.assertEqual(url_for('login'),'/portal/entrar')

    def test_portal_database_unavailable(self):
        import psycopg2
        host=Flask('legacy')
        host.add_url_rule('/login','login',lambda:'Original')
        env={'PORTAL_SECRET':'z'*48,'RAFAH_PORTAL_STAGE':'1',
             'PORTAL_DATABASE_URL':'postgresql://example.invalid/test'}
        with patch.dict(os.environ,env), patch('psycopg2.connect',
                side_effect=psycopg2.OperationalError('private diagnostic')):
            mount(host)
            client=host.test_client()
            response=client.get('/portal/entrar')
            self.assertEqual(response.status_code,503)
            self.assertNotIn('private diagnostic',response.text)
            self.assertEqual(response.headers['Cache-Control'],'no-store')
            self.assertEqual(client.get('/login').text,'Original')

    def test_wrong_database_rejected(self):
        env={'PORTAL_SECRET':'x'*60,'RAFAH_PORTAL_STAGE':'0','RAFAH_PORTAL_LIVE':'1',
             'PORTAL_DATABASE_URL':'postgresql://other:example@localhost:5432/postgres'}
        with patch.dict(os.environ,env),self.assertRaises(RuntimeError):
            mount(Flask('legacy'))

    def test_activation_and_limit(self):
        import secrets, tempfile, sqlite3
        from portal.portal import create_app, SCHEMA, AGENDA, directory
        with tempfile.TemporaryDirectory() as folder:
            path=folder+'/empty.sqlite'
            with sqlite3.connect(path) as conn:
                conn.executescript(SCHEMA+';'+AGENDA+';'+directory.DDL)
            app=create_app(dict(TESTING=True,SECRET_KEY=secrets.token_hex(32),DATABASE=path,
                                SESSION_COOKIE_SECURE=False,PORTAL_LIVE=True))
            client=app.test_client()
            def post(endpoint,**data):
                client.get(endpoint)
                with client.session_transaction() as sess:
                    data['csrf']=sess['csrf']
                return client.post(endpoint,data=data).status_code
            code=secrets.token_hex(32)
            addr='rafahmedbr@gmail.com'
            pwd=secrets.token_hex(16)
            with patch.dict(os.environ,{'PORTAL_FIRST_ACCESS':code}):
                self.assertEqual(post('/ativar',name='A',email='other@example.org',password=pwd,code=code),400)
                self.assertEqual(post('/ativar',name='A',email=addr,password=pwd,code=code),302)
                self.assertEqual(post('/ativar',name='B',email=addr,password=pwd,code=code),400)
                self.assertEqual(post('/entrar',email=addr,password=pwd),302)
                self.assertIn('Nova instituição',client.get('/').text)
                self.assertEqual(post('/sair'),302)
                for _ in range(8):
                    self.assertEqual(post('/entrar',email=addr,password='bad'),200)
                self.assertEqual(post('/entrar',email=addr,password='bad'),429)
