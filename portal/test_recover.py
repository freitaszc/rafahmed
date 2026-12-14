import tempfile, unittest, sqlite3, secrets
from portal.portal import create_app, digest, now

class Recovery(unittest.TestCase):
    def test_recovery(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=tmp+'/test.db'
            app=create_app(dict(TESTING=True,SECRET_KEY=secrets.token_hex(32),DATABASE=path,SESSION_COOKIE_SECURE=False))
            email='admin@example.org'
            old,new,code=[secrets.token_hex(16) for _ in range(3)]
            self.assertEqual(app.test_cli_runner().invoke(args=['init-portal',email,'--password',old]).exit_code,0)
            a,b=app.test_client(),app.test_client()
            def post(c,url,**kw):
                c.get(url)
                with c.session_transaction() as s:
                    kw['csrf']=s['csrf']
                return c.post(url,data=kw)
            self.assertIn('Esqueci minha senha',a.get('/entrar').text)
            self.assertEqual(post(a,'/entrar',email=email,password=old).status_code,302)
            self.assertIn('Redefinir senha',a.get('/').text)
            def reset(c=code,e=email,p=new):
                return post(b,'/recuperar',email=e,code=c,password=new,confirm=p).location
            self.assertEqual(b.post('/recuperar').status_code,403)
            with sqlite3.connect(path) as db:
                db.execute('insert into attempts values(?,1,?)',('reset:'+digest('1:1:'+code),now()-901))
            self.assertEqual(reset(),'/recuperar')
            with sqlite3.connect(path) as db:
                db.execute('insert into attempts values(?,1,?)',('reset:'+digest('1:1:'+code),now()))
            for kw in [dict(c='wrong'),dict(e='other@example.org'),dict(p=old)]:
                self.assertEqual(reset(**kw),'/recuperar')
            self.assertEqual(a.get('/').status_code,200)
            self.assertEqual(reset(),'/entrar')
            self.assertEqual(a.get('/').status_code,302)
            self.assertEqual(reset(),'/recuperar')
            self.assertEqual(post(b,'/entrar',email=email,password=old).status_code,200)
            self.assertEqual(post(b,'/entrar',email=email,password=new).status_code,302)
