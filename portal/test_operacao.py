import json, os, re, sys, tempfile, unittest
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from portal.portal import create_app, notify_office
from flask import Flask
from werkzeug.middleware.dispatcher import DispatcherMiddleware

class Operation(unittest.TestCase):
    def test_mail_privacy(self):
        with patch.dict(os.environ,{'RAFAH_RESEND_KEY':'fake','RAFAH_MAIL_FROM':'test@example.org'}),patch('portal.portal.http.client.HTTPSConnection') as mail:
            server=mail.return_value
            server.getresponse.return_value.status=200
            server.getresponse.return_value.read.return_value=b'{"id":"test"}'
            self.assertTrue(notify_office(23))
            payload=json.loads(server.request.call_args.args[2])
            self.assertEqual(payload['to'],['rafahmedbr@gmail.com'])
            self.assertIn('RM23',payload['text'])
            self.assertNotIn('Consulta',payload['text'])
            server.request.side_effect=TimeoutError()
            self.assertFalse(notify_office(24))

    def test_mounted_workflow(self):
        with tempfile.TemporaryDirectory() as tmp,patch.dict(os.environ,{'RAFAH_RESEND_KEY':''}):
            path=os.getenv('PORTAL_OPS_TEST_URL') or tmp+'/temp.db'
            app=create_app(dict(TESTING=True,SECRET_KEY='w'*48,DATABASE=path,SESSION_COOKIE_PATH='/portal',SESSION_COOKIE_SECURE=False))
            pwd='only-example-1234'
            outcome=app.test_cli_runner().invoke(args=['init-portal','office@example.org','--password',pwd])
            self.assertEqual(outcome.exit_code,0,str(outcome.exception))
            host=Flask('host')
            host.wsgi_app=DispatcherMiddleware(host.wsgi_app,{'/portal':app})
            def post(c,url,status=302,**fields):
                h=c.get('/portal/entrar' if url in ('entrar','ativar') else '/portal/').text
                fields['csrf']=re.search('name="csrf" value="([^"]+)"',h)[1]
                r=c.post('/portal/'+url,data=fields)
                self.assertEqual(r.status_code,status,url)
                if status==302:
                    self.assertTrue(r.location.startswith('/portal/'))
                return r.text
            admin=host.test_client()
            with admin.get('/portal/static/portal.webmanifest') as manifest:
                self.assertEqual(manifest.status_code,200)
            post(admin,'entrar',email='office@example.org',password=pwd)
            post(admin,'instituicao',name='Igreja Teste',kind='Igreja',program='PastoreAR')
            post(admin,'instituicao',name='Empresa Teste',kind='Empresa')
            post(admin,'programa',400,org=2,program='Comunhão')
            post(admin,'programa',org=1,program='Servir')
            post(admin,'equipe',name='Equipe A',phone='31900000000',email='worker@example.org')
            def activate(role,email,org):
                message=post(admin,'convidar',200,role=role,email=email,org=org)
                code=re.search('<code>(.*?)</code>',message)[1]
                self.assertIn('Convites pendentes (1)',admin.get('/portal/').text)
                c=host.test_client()
                post(c,'ativar',name='Teste',email=email,code=code,password=pwd)
                post(c,'entrar',email=email,password=pwd)
                return c
            staff=activate('staff','worker@example.org','')
            self.assertIn('Conta ativa vinculada',admin.get('/portal/').text)
            manager=activate('manager','manager@example.org',1)
            other=activate('manager','other@example.org',2)
            self.assertIn('Programa Servir',manager.get('/portal/').text)
            self.assertNotIn('Igreja Teste',other.get('/portal/').text)
            post(manager,'convidar',200,email='new@example.org')
            self.assertNotIn('new@example.org',other.get('/portal/').text)
            post(other,'revogar',403,email='new@example.org',role='member',org=1)
            post(manager,'revogar',email='new@example.org',role='member',org=1)
            self.assertNotIn('new@example.org',manager.get('/portal/').text)
            post(manager,'pedido',service='Campanha')
            post(manager,'pedido',day='2099-01-02',period='Manhã',service='Relatório institucional')
            self.assertNotIn('02/01/2099 · Manhã',admin.get('/portal/').text)
            self.assertNotIn('02/01/2099',other.get('/portal/').text)
            self.assertNotIn('02/01/2099',staff.get('/portal/').text)
            with patch('portal.portal.notify_office',return_value=True):
                post(admin,'avisar',id=2)
                post(admin,'avisar',409,id=2)
            post(admin,'concluir',400,id=2)
            post(admin,'concluir',id=2,delivered='yes')
            self.assertIn('RM2 · Concluído',manager.get('/portal/').text)

            post(manager,'pedido',service='DDS',day='2099-05-10',requested_time='08:15',mode='custom',topic='Escuta ativa',audience='42',requested_minutes='15')
            for c in (admin,manager):
                view=c.get('/portal/').text
                for label in ('Escuta ativa','08:15 (Brasília)','42 pessoas','15 min'):
                    self.assertIn(label,view)
            self.assertNotIn('Escuta ativa',other.get('/portal/').text)
            post(manager,'pedido',service='Treinamento',mode='free',topic='Ignorar')
            self.assertIn('Tema livre',admin.get('/portal/').text)
            post(manager,'pedido',service='Relatório institucional',mode='custom',topic='Ignorar',day='2099-09-09')
            self.assertNotIn('Ignorar',admin.get('/portal/').text)
            self.assertNotIn('09/09/2099',admin.get('/portal/').text)
            for bad in [dict(audience='0'),dict(requested_minutes='481'),dict(requested_time='09:00'),dict(mode='custom',topic=' ')]:
                post(manager,'pedido',400,service='DDS',**bad)

            post(manager,'pedido',400,service='Solicitar consultas',specialty='Outra')
            for specialty in ('Clínica geral','Psicologia','Psiquiatria','Orientação'):
                post(manager,'pedido',service='Solicitar consultas',specialty=specialty)
                self.assertIn('Consulta · '+specialty,admin.get('/portal/').text)
                self.assertNotIn('Consulta · '+specialty,other.get('/portal/').text)

            post(manager,'simular',403,perfil='admin')
            post(staff,'simular',403,perfil='member')
            post(admin,'simular',400,perfil='invalid')
            original=admin.get('/portal/').text
            self.assertIn('Testar perfis',original)
            stale=re.search('name="csrf" value="([^"]+)"',original)[1]
            post(admin,'simular',perfil='manager')
            self.assertEqual(admin.post('/portal/pedido',data=dict(csrf=stale,service='DDS')).status_code,403)
            self.assertNotIn('Igreja Teste',admin.get('/portal/').text)
            with patch('portal.portal.notify_office') as send:
                post(admin,'pedido',service='DDS',mode='custom',topic='Teste exclusivo')
                post(admin,'simular',perfil='member')
                self.assertNotIn('Teste exclusivo',admin.get('/portal/').text)
                post(admin,'pedido',service='Clínica geral')
                self.assertNotIn('mailto:',admin.get('/portal/').text)
                send.assert_not_called()
            post(admin,'simular',perfil='admin')
            self.assertIn('Teste exclusivo',admin.get('/portal/').text)
            post(admin,'agendar',staff=3,slot='2099-12-01T12:00',id=1)
            post(admin,'simular',perfil='staff')
            self.assertIn('Teste exclusivo',admin.get('/portal/').text)
            post(admin,'simular',perfil='encerrar')
            restored=admin.get('/portal/').text
            self.assertIn('Igreja Teste',restored)
            self.assertNotIn('Teste exclusivo',restored)
            self.assertNotIn('Simulação ativa',restored)
            person=activate('member','participant@example.org',1)
            second=activate('member','another@example.org',2)
            def recipient_id(c):
                return re.search(r'<option value="(\d+)">Teste · ',c.get('/portal/').text)[1]
            mid=recipient_id(manager)
            service='Solicitar atendimento para um colaborador'
            post(other,'pedido',403,service=service,recipient=mid)
            post(manager,'pedido',403,service=service,recipient=recipient_id(other))
            with patch('portal.portal.notify_office') as notify:
                post(manager,'pedido',service=service,recipient=mid)
                ref=re.search('name="ref" value="([^"]+)"',person.get('/portal/').text)[1]
                self.assertNotIn(ref,second.get('/portal/').text)
                post(second,'pedido',409,ref=ref,decision='decline')
                post(person,'pedido',ref=ref,decision='decline')
                notify.assert_not_called()
                post(manager,'pedido',service=service,recipient=mid)
                ref=re.search('name="ref" value="([^"]+)"',person.get('/portal/').text)[1]
                post(person,'pedido',ref=ref,decision='accept',service='Psicologia')
                notify.assert_called_once()
                post(person,'pedido',409,ref=ref,decision='accept',service='Psicologia')
                self.assertIn('<b>Psicologia</b>',person.get('/portal/').text)
                self.assertNotIn('<b>Psicologia</b>',manager.get('/portal/').text)
            fields=dict(org=1,revision=0,start='2027-01-01',end='2028-01-01',training=5,dds=8)
            post(manager,'contrato',403,**fields)
            post(admin,'contrato',400,**dict(fields,end='2026-01-01'))
            post(admin,'contrato',400,**dict(fields,dds=-1))
            post(admin,'contrato',**fields)
            post(admin,'contrato',409,**fields)
            self.assertIn('01/01/2028',manager.get('/portal/').text)
            self.assertNotIn('01/01/2028',other.get('/portal/').text)
            self.assertNotIn('Salvar contrato',manager.get('/portal/').text)

    def test_contract_windows(self):
        from portal.portal import contract_cards
        from datetime import date
        org=dict(id=4,name='Demo',contract_start='2027-01-01',contract_end='2028-01-01',contract_terms='{"dds":4}')
        ticket=dict(kind='institution',service='DDS',state='Concluído',slot='2027-01-01 09:00',org=4)
        rows=[ticket,dict(ticket,slot='2028-01-01 09:00'),dict(ticket,state='Cancelado'),dict(ticket,kind='individual')]
        for day,label in [('2026-12-31','Futuro'),('2027-01-01','Vigente'),('2027-12-02','Renovar em breve'),('2028-01-01','Encerrado')]:
            card=contract_cards([org],rows,date.fromisoformat(day))[0]
            self.assertEqual(card['status'],label)
            self.assertEqual(card['used']['dds'],1)
