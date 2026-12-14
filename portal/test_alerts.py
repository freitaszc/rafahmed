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
