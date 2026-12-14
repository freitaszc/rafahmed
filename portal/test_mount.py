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
