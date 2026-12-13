"""Blocos 04 e 05: perfis, convites, isolamento entre instituições, estrutura, contratos e importação."""
import io
import re
import unittest

from testkit import PortalCase, PWD


class Institutions(PortalCase):
    def setUp(self):
        super().setUp()
        self.admin = self.client('admin@example.org')
        self.post(self.admin, 'instituicao', name='Empresa Alfa (fictícia)', kind='Empresa')
        self.post(self.admin, 'instituicao', name='Igreja Beta (fictícia)', kind='Igreja')
        self.ga = self.invite(self.admin, 'manager', 1, 'GestorA')
        self.gb = self.invite(self.admin, 'manager', 2, 'GestorB')

    def unit_id(self, org, name):
        return self.sql('SELECT id FROM unit WHERE org=? AND name=?', org, name)[0][0]

    def test_church_programs_only(self):
        names = sorted(r[0] for r in self.sql("SELECT name FROM unit WHERE org=2 AND kind='Programa'"))
        self.assertEqual(names, sorted(['Comunhão', 'Servir', 'PastoreAR']))
        self.post(self.admin, 'instituicao/2/unidade', 400, kind='Programa', name='Outro programa')
        self.post(self.admin, 'instituicao/2/unidade', 400, kind='Setor', name='Financeiro')
        self.post(self.admin, 'instituicao/1/unidade', 400, kind='Programa', name='Servir')
        self.post(self.ga, 'instituicao/1/unidade', kind='Setor', name='Produção')
        self.post(self.ga, 'instituicao/1/unidade', 409, kind='Setor', name='produção')
        page = self.page(self.gb, '/instituicao/2')
        self.assertIn('PastoreAR', page)
        self.assertIn('Não é operadora de plano de saúde', page)

    def test_manager_cannot_reach_other_institution(self):
        member_b = self.invite(self.gb, 'member', '', 'MembroB')
        mb = self.sql("SELECT id FROM account WHERE email='membrob@example.org'")[0][0]
        self.assertEqual(self.ga.get('/instituicao/2').status_code, 403)
        self.post(self.ga, 'instituicao/2/unidade', 403, kind='Unidade', name='X')
        self.post(self.ga, 'instituicao/1/contrato', 403, code='C1', starts='2026-01-01', ends='2026-12-31', service='Campanha')
        self.post(self.ga, 'situacao', 403, id=mb)
        self.post(self.ga, 'revogar', 403, id=mb)
        self.assertNotIn('MembroB', self.page(self.ga, '/?org=2&q=Membro'))
        # Convite: gestor A tentando convidar para a instituição 2 cai na própria instituição
        self.post(self.ga, 'convidar', 200, email='forcado@example.org', org=2, role='manager')
        self.assertEqual(tuple(self.sql("SELECT org,role FROM invite WHERE email='forcado@example.org'")[0]), (1, 'member'))
        self.gb.get('/')
        self.post(self.gb, 'convidar', 200, email='pendente@example.org')
        h = self.sql("SELECT hash FROM invite WHERE email='pendente@example.org'")[0][0]
        self.post(self.ga, 'cancelar-convite', 403, invite=h)
        self.assertNotIn('pendente@example.org', self.page(self.ga))
        # Importação: o parâmetro org é ignorado para gestor
        self.assertIn('Empresa Alfa', self.page(self.ga, '/importar?org=2'))
        self.assertEqual(self.ga.get('/instituicao/99').status_code, 403)
        self.assertEqual(self.admin.get('/instituicao/99').status_code, 404)
        self.assertEqual(member_b.get('/instituicao/2').status_code, 403)

    def test_staff_invite_requires_confirmation(self):
        self.post(self.admin, 'convidar', 400, email='prof@example.org', role='staff', org='')
        self.post(self.admin, 'convidar', 400, email='prof@example.org', role='staff', org='', title='Medicina')
        self.post(self.admin, 'convidar', 400, email='prof@example.org', role='staff', org='', title='Gestão', confirmado='1')
        prof = self.invite(self.admin, 'staff', None, 'Prof', title='Psicologia', confirmado='1')
        self.assertEqual(tuple(self.sql("SELECT role,org,title FROM account WHERE email='prof@example.org'")[0]), ('staff', None, 'Psicologia'))
        self.assertIn('Profissional', self.page(prof))
        self.post(self.ga, 'convidar', 200, email='x2@example.org', role='staff', title='Medicina', confirmado='1')
        self.assertEqual(self.sql("SELECT role FROM invite WHERE email='x2@example.org'")[0][0], 'member')

    def test_invite_expired_reused_and_creator_disabled(self):
        html = self.post(self.ga, 'convidar', 200, email='vencido@example.org').get_data(as_text=True)
        code = re.search('<code>(.*?)</code>', html)[1]
        with self.app.connect() as c:
            c.execute('UPDATE invite SET expires=1')
        n = self.app.test_client()
        n.get('/ativar')
        self.post(n, 'ativar', 400, email='vencido@example.org', name='V', code=code, password=PWD)
        html = self.post(self.ga, 'convidar', 200, email='orfao@example.org').get_data(as_text=True)
        code = re.search('<code>(.*?)</code>', html)[1]
        ga_id = self.sql("SELECT id FROM account WHERE email='gestora@example.org'")[0][0]
        self.post(self.admin, 'situacao', id=ga_id)
        self.post(n, 'ativar', 400, email='orfao@example.org', name='O', code=code, password=PWD)
        self.assertEqual(self.ga.get('/').status_code, 302)
        self.login(self.app.test_client(), 'gestora@example.org', expect=200)
        events = [r[0] for r in self.sql('SELECT event FROM history WHERE target=?', ga_id)]
        self.assertIn('Desligamento', events)
        self.post(self.admin, 'situacao', id=ga_id)
        self.assertIn('Reativação', [r[0] for r in self.sql('SELECT event FROM history WHERE target=?', ga_id)])
        self.login(self.app.test_client(), 'gestora@example.org')

    def test_contract_services_and_limits(self):
        member = self.invite(self.ga, 'member', '', 'Colab')
        self.post(self.admin, 'instituicao/1/contrato', 400, code='C1', starts='2026-01-01', ends='2025-01-01', service='Campanha')
        self.post(self.admin, 'instituicao/1/contrato', code='C1', starts='2020-01-01', ends='2099-12-31',
                  service=['Campanha', 'Psicologia'], quota_Campanha='1', responsible='Responsável fictício')
        self.post(self.admin, 'instituicao/1/contrato', 409, code='C1', starts='2020-01-01', ends='2099-12-31', service='Campanha')
        self.post(self.ga, 'pedido', service='Campanha')
        r = self.post(self.ga, 'pedido', 409, service='Campanha')
        self.assertIn('Limite do contrato', r.get_data(as_text=True))
        self.post(self.ga, 'pedido', 400, service='Palestra')
        self.post(member, 'pedido', service='Psicologia')
        self.post(member, 'pedido', 400, service='Psiquiatria')
        page = self.page(self.ga, '/instituicao/1')
        self.assertIn('Contrato C1', page)
        self.assertNotIn('limite 1', page)  # gestor não vê quantidades
        self.assertIn('limite 1', self.page(self.admin, '/instituicao/1'))
        # Instituição sem contrato segue o fluxo de homologação
        self.post(self.gb, 'pedido', service='Palestra')

    def test_import_csv_preview_duplicates_and_confirm(self):
        self.post(self.ga, 'instituicao/1/unidade', kind='Setor', name='Produção')
        self.invite(self.ga, 'member', '', 'Existente')
        csv = ('nome;e-mail;setor\nAna Ficticia;ana@example.org;Produção\nBeto;email-invalido;\n'
               'Ana de novo;ANA@example.org;\nJá existe;existente@example.org;\nCaio;caio@example.org;Inexistente\n'
               'Dani;dani@example.org;\n').encode('utf-8')
        r = self.post(self.ga, 'importar', 200, files={'file': (io.BytesIO(csv), 'lista.csv')})
        page = r.get_data(as_text=True)
        self.assertIn('2 de 6', page)
        for status in ('E-mail inválido', 'Duplicado no arquivo', 'Já possui acesso', 'não cadastrado'):
            self.assertIn(status, page)
        self.assertFalse(self.sql("SELECT 1 FROM invite WHERE email='ana@example.org'"))  # prévia não grava convite
        token = re.search(r'name="token" value="([^"]+)"', page)[1]
        self.post(self.gb, 'importar/confirmar', 400, token=token)  # outro gestor não usa a prévia
        r = self.post(self.ga, 'importar/confirmar', 200, token=token)
        codes = dict(re.findall(r'<td>([^<]+@example.org)</td><td><code>([^<]+)</code>', r.get_data(as_text=True)))
        self.assertEqual(set(codes), {'ana@example.org', 'dani@example.org'})
        self.post(self.ga, 'importar/confirmar', 400, token=token)  # prévia de uso único
        n = self.app.test_client()
        n.get('/ativar')
        self.post(n, 'ativar', email='ana@example.org', name='Ana', code=codes['ana@example.org'], password=PWD)
        self.assertEqual(tuple(self.sql("SELECT org,role,unit FROM account WHERE email='ana@example.org'")[0]),
                         (1, 'member', self.unit_id(1, 'Produção')))

    @unittest.skipUnless(__import__('importlib').util.find_spec('openpyxl'), 'openpyxl não instalado')
    def test_import_xlsx(self):
        import openpyxl
        book = openpyxl.Workbook()
        sheet = book.active
        sheet.append(['Email', 'Nome', 'Programa'])
        sheet.append(['pastor@example.org', 'Pastor fictício', 'PastoreAR'])
        sheet.append(['membro@example.org', None, 'Comunhão'])
        data = io.BytesIO()
        book.save(data)
        data.seek(0)
        r = self.post(self.gb, 'importar', 200, files={'file': (data, 'lista.xlsx')})
        self.assertIn('2 de 2', r.get_data(as_text=True))
        r = self.post(self.gb, 'importar', 400, files={'file': (io.BytesIO(b'x'), 'lista.pdf')})
        self.assertIn('.csv ou .xlsx', r.get_data(as_text=True))

    def test_admin_search_by_person_and_institution(self):
        self.invite(self.ga, 'member', '', 'Zeca')
        self.assertIn('Zeca', self.page(self.admin, '/?q=zeca'))
        self.assertNotIn('Zeca', self.page(self.admin, '/?org=2&q=zeca'))
        self.assertIn('Zeca', self.page(self.ga, '/?q=zec'))


if __name__ == '__main__':
    unittest.main()
