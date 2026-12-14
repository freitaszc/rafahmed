import os,sys,unittest,tempfile
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from portal.portal import create_app

class Directory(unittest.TestCase):
    def test_binding(self):
        with tempfile.TemporaryDirectory() as folder:
            app=create_app(dict(TESTING=True,SECRET_KEY='x'*48,DATABASE=folder+'/test.db'))
            cli=app.test_cli_runner()
            def run(*args):
                return cli.invoke(args=list(args))
            self.assertEqual(run('init-portal','admin@example.org','--password','testPassword123').exit_code,0)
            args=['link-company','42','--kind','Empresa']
            with patch('portal.directory.lookup',return_value='Empresa fictícia'):
                self.assertIn('Nenhum vínculo',run(*args).output)
                self.assertIn('registrado',run(*args,'--apply').output)
                self.assertIn('já existente',run(*args,'--apply').output)
                self.assertNotEqual(run('link-company','43','--kind','Empresa','--apply').exit_code,0)
                self.assertNotEqual(run('link-company','42','--kind','Igreja','--apply').exit_code,0)
