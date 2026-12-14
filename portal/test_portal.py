import os, sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import unittest, tempfile, sqlite3, re
from portal.portal import create_app

class Flow(unittest.TestCase):
    def test_cycle(self):
        with tempfile.TemporaryDirectory() as folder:
            path=folder+'/test.db'
            path=os.environ.get("PORTAL_TEST_URL") or path
            app=create_app(dict(TESTING=True, SECRET_KEY='x'*48,DATABASE=path,SESSION_COOKIE_SECURE=False))
            pwd='ficticio-teste-123'
            init=app.test_cli_runner().invoke(args=['init-portal','admin@example.org','--password',pwd])
            self.assertEqual(init.exit_code,0,init.output)
            def post(c,url,status=302,**data):
                with c.session_transaction() as s:
                    data['csrf']=s['csrf']
                r=c.post('/'+url,data=data)
                self.assertEqual(r.status_code,status,(url,r.status_code))
                return r.get_data(as_text=True)
            def login(c,email):
                c.get('/entrar')
                post(c,'entrar',email=email,password=pwd)
                return c.get('/').get_data(as_text=True)
            admin=app.test_client()
            login(admin,'admin@example.org')
            self.assertEqual(admin.post('/instituicao').status_code,403)
            for name,kind in [('CIPALAM','Empresa'),('Igreja exemplo','Igreja')]:
                post(admin,'instituicao',name=name,kind=kind)
            def invite(c,role,org,name):
                email=name+'@example.org'
                html=post(c,'convidar',200,email=email,org=org,role=role)
                code=re.search('<code>(.*?)</code>',html)[1]
                client=app.test_client()
                client.get('/ativar')
                values=dict(email=email,name=name,code=code,password=pwd)
                post(client,'ativar',**values)
                client.get('/entrar')
                post(client,'ativar',400,**values)
                login(client,email)
                return client
            a=invite(admin,'manager',1,'Alice')
            b=invite(admin,'manager',2,'Bia')
            member=invite(a,'admin',2,'Carlos')
            doctor=invite(admin,'staff',None,'Dora')
            other=invite(admin,'staff',None,'Eva')
            def view(c,url='/'):
                return c.get(url).get_data(as_text=True)
            self.assertIn('Carlos',view(a))
            self.assertNotIn('Carlos',view(b,'/?org=1'))
            post(b,'situacao',403,id=4)
            post(member,'convidar',403)
            post(member,'pedido',service='Psiquiatria')
            self.assertNotIn('RM1 ·',view(a))
            self.assertNotIn('<b>Psiquiatria</b>',view(a))
            post(a,'pedido',service='Campanha')
            self.assertNotIn('RM2',view(b))
            self.assertIn('RM1',view(admin))
            ag=dict(staff=5,slot='2099-10-03T11:30')
            post(a,'agendar',403,id=1,**ag)
            post(admin,'agendar',id=1,**ag)
            post(admin,'agendar',409,id=2,**ag)
            self.assertIn('Carlos',view(doctor))
            self.assertNotIn('Carlos',view(other))
            self.assertIn('Dora',view(member))
            post(a,'situacao',id=4)
            self.assertEqual(member.get('/').status_code,302)
            post(a,'situacao',id=4)
            self.assertEqual(member.get('/').status_code,302)
            self.assertIn('Dora',login(member,'Carlos@example.org'))
            from portal.pgstore import Store
            with (Store(path) if path.startswith("postgres") else sqlite3.connect(path)) as db:
                self.assertEqual(db.execute('SELECT count(*) FROM outbox').fetchone()[0],2)
                self.assertFalse(db.execute('SELECT 1 FROM invite').fetchone())
                self.assertFalse(db.execute('SELECT 1 FROM account WHERE password=?',(pwd,)).fetchone())
            post(member,'pedido',400,service='Treinamento')
            post(a,'pedido',400,service='Psicologia')
            post(a,'pedido',service='Treinamento',org=2)
            post(a,'pedido',service='Relatório institucional')
            post(b,'pedido',service='Apoio à NR-1',org=1)
            post(admin,'agendar',id=3,staff=6,slot='2099-10-04T09:00')
            for client, expected in [(admin,{1,2,3,4,5}), (a,{2,3,4}), (b,{5}),
                                     (member,{1}), (doctor,{1}), (other,{3})]:
                page=view(client,'/?org=2')
                self.assertEqual(set(map(int,re.findall(r'RM(\d+) ·',page))),expected)
            self.assertIn('Treinamento',view(other))
            self.assertNotIn('Carlos',view(other))
            self.assertNotIn('CIPALAM',view(b))
            for c in (member,doctor):
                self.assertEqual(c.get('/indicadores?csv=1').status_code,403)
            report=view(a,'/indicadores?org=2')
            self.assertIn('3 no total',report)
            self.assertIn('04/10/2099 às 09:00',report)
            self.assertNotIn('Igreja exemplo',report)
            self.assertNotIn('Carlos',report)
            self.assertNotIn('Psiquiatria',report)
            self.assertIn('Serviço;Treinamento;0',view(b,'/indicadores?org=1&csv=1'))
            self.assertIn('1 no total',view(admin,'/indicadores?org=2'))
            self.assertIn('0 no total',view(a,'/indicadores?mes=2000-01'))
            self.assertEqual(a.get('/indicadores?mes=2026-13').status_code,400)
            self.assertNotIn('Igreja exemplo',view(a))
            with (Store(path) if path.startswith("postgres") else sqlite3.connect(path)) as db:
                rows=db.execute('SELECT ticket FROM outbox ORDER BY ticket').fetchall()
                self.assertEqual([row[0] for row in rows],[1,2,3,4,5])
            post(admin,'agendar',409,id=2,staff=5,slot='2099-10-03T11:15',duration=30)
            post(admin,'agendar',400,id=2,staff=[5,6],slot='2099-10-03T12:30')
            post(admin,'agendar',id=2,staff=5,slot='2099-10-03T12:30')
            post(member,'pedido',service='Psicologia')
            post(admin,'agendar',409,id=6,staff=6,slot='2099-10-03T12:00')
            post(a,'pedido',service='Treinamento')
            post(admin,'agendar',409,id=7,staff=[5,6],slot='2099-10-04T09:30')
            post(admin,'agendar',id=7,staff=[5,6],slot='2099-10-04T10:00',duration=120)
            post(a,'equipe',403,name='Negado')
            post(admin,'equipe',400,name='Inválido',staff=1)
            for n in (5,6):
                post(admin,'equipe',name='Teste '+str(n),phone='3190000000'+str(n),staff=n)
            page=view(admin)
            for n in (5,6):
                self.assertIn('https://wa.me/553190000000'+str(n),page)
            self.assertIn('Treinamento%20em%2004',page)
            self.assertNotIn('wa.me',view(a))
            self.assertNotIn('wa.me',view(doctor))
            for client in [a,doctor,other]:
                self.assertIn('RM7',view(client))
                self.assertIn('120 min',view(client))
            self.assertNotIn('RM7',view(b))
            post(admin,'agendar',409,id=4,staff=6,slot='2099-10-04T11:45')
            post(admin,'agendar',400,id=4,staff=6,slot='2099-10-04T12:00',duration=-1)
            post(admin,'agendar',id=4,staff=6,slot='2099-10-04T12:00')
            post(a,'cancelar',403,id=7)
            post(admin,'concluir',409,id=7)
            post(admin,'reagendar',409,id=7,staff=6,slot='2099-10-04T12:00')
            self.assertIn('120 min',view(doctor))
            post(admin,'reagendar',id=7,staff=6,slot='2099-10-04T10:15')
            self.assertNotIn('RM7',view(doctor))
            self.assertIn('10:15',view(other))
            post(admin,'cancelar',id=7)
            self.assertIn('RM7 · Cancelado',view(a))
            post(admin,'agendar',id=5,staff=6,slot='2099-10-04T10:15')
            with (Store(path) if path.startswith("postgres") else sqlite3.connect(path)) as db:
                db.execute("UPDATE ticket SET slot='2020-01-01 10:00' WHERE id=5")
            post(admin,'concluir',id=5)
            self.assertIn('RM5 · Concluído',view(b))
            post(admin,'cancelar',409,id=5)
