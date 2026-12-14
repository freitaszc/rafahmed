import sys, pathlib
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
import sqlite3,unittest,os,time,tempfile,secrets
from unittest.mock import patch
from portal import alerts
from portal.portal import SCHEMA,AGENDA,create_app

class NotificationTests(unittest.TestCase):
    def setUp(self):
        self.c=c=sqlite3.connect(':memory:')
        self.addCleanup(c.close)
        c.row_factory=sqlite3.Row
        c.executescript(SCHEMA+';'+AGENDA)
        for role in ['member','staff','staff']:
            c.execute("INSERT INTO account(name,email,password,role,org) VALUES('Fake',?,'!',?,?)",(secrets.token_hex(5)+'@example.org',role,1 if role=='member' else None))
        c.execute("INSERT INTO ticket(owner,org,kind,service,slot) VALUES(1,1,'individual','Psiquiatria','2099-01-01 12:00')")
        c.execute('INSERT INTO booking VALUES(1,2,30)')

    @patch('portal.alerts.smtp',return_value='accepted')
    def test_schedule_privacy(self,send):
        c=self.c
        alerts.changed(c,1,'agendar')
        alerts.drain(c,None)
        self.assertEqual(send.call_count,2)
        self.assertNotIn('Psiquiatria',str(send.call_args_list))
        c.execute('UPDATE booking SET staff=3')
        alerts.changed(c,1,'reagendar',[2])
        alerts.drain(c,None)
        self.assertEqual(send.call_count,5)
        alerts.changed(c,1,'cancelar')
        alerts.drain(c,None)
        self.assertEqual(send.call_count,7)
        self.assertEqual(c.execute("select count(*) from alerts where status='pending'").fetchone()[0],0)

    @patch('portal.alerts.smtp',return_value='connection')
    def test_retry(self,send):
        alerts.add(self.c,'test','receipt',1,1)
        alerts.add(self.c,'test','receipt',1,1)
        alerts.drain(self.c,None)
        alerts.drain(self.c,None)
        send.assert_called_once()
        self.c.execute('update alerts set due=0')
        send.return_value='accepted'
        alerts.drain(self.c,None)
        self.assertEqual(self.c.execute('select status from alerts').fetchone()[0],'accepted')

    @patch('portal.alerts.smtp')
    def test_disabled(self,send):
        alerts.add(self.c,'test','receipt',1,1)
        self.c.execute('update account set active=0')
        alerts.drain(self.c,None)
        send.assert_not_called()

    @patch.dict(os.environ,dict(SMTP_SERVER='example.org',SMTP_USERNAME='test@example.org',SMTP_PASSWORD='dummy',SMTP_PORT='587'))
    @patch('portal.alerts.smtplib.SMTP')
    def test_tls(self,client):
        client.return_value.send_message.return_value={}
        self.assertEqual(alerts.smtp('test@example.org','test','ok'),'accepted')
        client.return_value.starttls.assert_called_once()
        self.assertEqual(alerts.smtp('a@example.org,b@example.org','test','ok'),'address')

    def test_security_headers_logout(self):
        with tempfile.TemporaryDirectory() as folder:
            app=create_app(dict(TESTING=True, SECRET_KEY=secrets.token_hex(32),DATABASE=folder+'/test.sqlite'))
            pwd=secrets.token_hex(16)
            app.test_cli_runner().invoke(args=['init-portal','example@example.org','--password',pwd])
            c=app.test_client()
            h=c.get('/entrar').headers
            for token in ['HttpOnly','Secure','SameSite=Lax']:
                self.assertIn(token,h['Set-Cookie'])
            self.assertEqual(h['X-Content-Type-Options'],'nosniff')
            self.assertEqual(h['Cache-Control'],'no-store')
            def post(url,**data):
                with c.session_transaction() as s:
                    data['csrf']=s['csrf']
                return c.post(url,data=data)
            post('/entrar',email='example@example.org',password=pwd)
            self.assertEqual(c.get('/').status_code,200)
            self.assertEqual(c.post('/sair').status_code,403)
            old=c.get_cookie('rafah_portal').value
            post('/sair')
            c.set_cookie('rafah_portal',old)
            self.assertEqual(c.get('/').status_code,302)

    @patch.dict(os.environ,{'RAFAH_RESEND_KEY':'fake','RAFAH_MAIL_FROM':'office@example.org'})
    @patch('portal.alerts.http.client.HTTPSConnection')
    def test_api(self,client):
        server=client.return_value
        server.getresponse.return_value.status=200
        server.getresponse.return_value.read.return_value=b'{"id":"ok"}'
        self.assertEqual(alerts.send('test@example.org','test','ok','testkey'),'accepted')
        self.assertEqual(alerts.send('a@example.org,b@example.org','test','ok','testkey'),'address')
        server.request.assert_called_once()
        self.assertNotIn('testkey',str(server.request.call_args))

    def test_personal_inbox(self):
        with tempfile.TemporaryDirectory() as folder:
            path=folder+'/test.sqlite'
            app=create_app(dict(TESTING=True,SECRET_KEY=secrets.token_hex(32),DATABASE=path))
            app.test_cli_runner().invoke(args=['init-portal','example@example.org','--password',secrets.token_hex(16)])
            with sqlite3.connect(path) as conn:
                conn.execute("INSERT INTO org(name,kind) VALUES('Demo','Empresa')")
                for i in [2,3]:
                    conn.execute("INSERT INTO account(name,email,password,role,org) VALUES('Teste',?,'!','member',1)",(str(i)+'@example.org',))
                alerts.add(conn,'one','receipt',2)
                alerts.add(conn,'two','schedule',3)
                alerts.add(conn,'later','reminder',2,due=int(time.time())+7200)
            c=app.test_client()
            with c.session_transaction() as s:
                s.update(uid=2,version=1,sid='example',csrf='csrf')
            html=c.get('/').text
            self.assertIn(alerts.TEXT['receipt'],html)
            self.assertNotIn(alerts.TEXT['schedule'],html)
            self.assertNotIn(alerts.TEXT['reminder'],html)
            self.assertEqual(c.post('/ler-avisos',data={'csrf':'csrf'}).status_code,302)
            self.assertNotIn(alerts.TEXT['receipt'],c.get('/').text)
            with c.session_transaction() as s:
                s.update(uid=3)
            self.assertIn(alerts.TEXT['schedule'],c.get('/').text)
