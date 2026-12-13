"""Blocos 08, 09 e 10: pesquisa desativada, direitos do titular e painel agregado com bloqueio de grupos pequenos."""
import csv
import io
import os
import re
import unittest
from unittest.mock import patch

from testkit import PortalCase, create_app
from portal.portal import suppress, safe_cell


class Survey(unittest.TestCase):
    def test_survey_stays_disabled(self):
        with patch.dict(os.environ, {'PORTAL_SURVEY_ENABLED': '1'}):
            with self.assertRaises(RuntimeError):
                create_app(dict(TESTING=True, SECRET_KEY='x' * 48, DATABASE='/tmp/nao-usado.db'))


class Suppression(unittest.TestCase):
    def test_small_groups_and_complementary(self):
        self.assertEqual(suppress({'a': 10, 'b': 3, 'c': 7}), {'a': 10, 'b': None, 'c': None})
        self.assertEqual(suppress({'a': 10, 'b': 3, 'c': 2}), {'a': 10, 'b': None, 'c': None})
        self.assertEqual(suppress({'a': 10, 'b': 0}), {'a': 10, 'b': 0})
        self.assertEqual(safe_cell('=HYPERLINK("x")'), '\'=HYPERLINK("x")')


class Rights(PortalCase):
    def test_public_request_code_shown_once_hash_only(self):
        c = self.app.test_client()
        page = self.page(c, '/direitos')
        self.assertIn('Revogação do consentimento', page)
        self.assertIn('(31) 98746-7163', page)
        r = self.post(c, 'direitos', 200, kind='Correção de dados', contact='titular@example.org', detail='Corrigir cadastro.')
        code = re.search(r'<code>(DT-[\w-]+)</code>', r.get_data(as_text=True))[1]
        self.assertGreaterEqual(len(code), 30)
        self.assertFalse(self.sql('SELECT 1 FROM rights_request WHERE hash=?', code))
        self.assertNotIn(code, repr([tuple(x) for x in self.sql('SELECT * FROM rights_request')]))
        status = self.post(c, 'direitos/consulta', 200, code=code).get_data(as_text=True)
        self.assertIn('Situação: Recebido', status)
        self.assertNotIn('titular@example.org', status)
        self.assertNotIn('Corrigir cadastro', status)
        self.assertIn('Protocolo não encontrado', self.post(c, 'direitos/consulta', 200, code='DT-errado').get_data(as_text=True))
        msg = self.sql("SELECT body FROM message WHERE kind='direitos'")[0][0]
        self.assertNotIn(code, msg)
        self.assertNotIn('titular@example.org', msg)
        admin = self.client('admin@example.org')
        self.assertIn('Corrigir cadastro', self.page(admin, '/direitos/painel'))
        rid = self.sql('SELECT id FROM rights_request')[0][0]
        self.post(admin, 'direitos/painel', id=rid, state='Em análise')
        c.get('/direitos')
        self.assertIn('Situação: Em análise', self.post(c, 'direitos/consulta', 200, code=code).get_data(as_text=True))
        self.post(c, 'direitos', 400, kind='Outro')

    def test_rights_rate_limit(self):
        c = self.app.test_client()
        c.get('/direitos')
        for _ in range(5):
            self.post(c, 'direitos', 200, kind='Portabilidade')
            c.get('/direitos')
        self.post(c, 'direitos', 429, kind='Portabilidade')


class Panel(PortalCase):
    totp = False  # foco no painel; 2FA coberto em test_security

    def setUp(self):
        super().setUp()
        self.admin = self.client('admin@example.org')
        self.post(self.admin, 'instituicao', name='Empresa Alfa (fictícia)', kind='Empresa')
        self.post(self.admin, 'instituicao', name='Igreja Beta (fictícia)', kind='Igreja')
        self.ga = self.invite(self.admin, 'manager', 1, 'GestorA')
        self.gb = self.invite(self.admin, 'manager', 2, 'GestorB')
        for name in ('Produção', 'Escritório'):
            self.post(self.ga, 'instituicao/1/unidade', kind='Setor', name=name)
        prod = self.sql("SELECT id FROM unit WHERE name='Produção'")[0][0]
        office = self.sql("SELECT id FROM unit WHERE name='Escritório'")[0][0]
        self.members = []
        for i in range(6):
            self.members.append(self.invite(self.ga, 'member', '', f'Prod{i}', unit=prod))
        for i in range(2):
            self.members.append(self.invite(self.ga, 'member', '', f'Esc{i}', unit=office))
        for m in self.members[:3]:
            self.post(m, 'pedido', service='Psicologia')
        self.post(self.ga, 'pedido', service='Campanha')

    def test_aggregates_and_suppression(self):
        page = self.page(self.ga, '/painel')
        # Só Escritório (2) é pequeno; Produção (6) é ocultado por supressão complementar, pois o total é exibido.
        self.assertIn('Setor: Produção</td><td>dados insuficientes', page)
        self.assertRegex(page, r'Setor: Escritório</td><td>dados insuficientes')
        self.assertRegex(page, r'Sem unidade informada</td><td>(0|dados insuficientes)')
        self.assertIn('Total: <b>8', page)
        self.assertRegex(page, r'Atendimentos individuais no mês</h2><p><b>dados insuficientes')
        self.assertNotIn('Psicologia', page)
        for m in self.members[3:5]:
            self.post(m, 'pedido', service='Psiquiatria')
        page = self.page(self.ga, '/painel')
        self.assertRegex(page, r'Atendimentos individuais no mês</h2><p><b>5')

    def test_export_same_permissions(self):
        r = self.ga.get('/painel.csv')
        self.assertEqual(r.status_code, 200)
        rows = list(csv.reader(io.StringIO(r.get_data(as_text=True).lstrip('\ufeff')), delimiter=';'))
        self.assertIn(['Participantes ativos', 'Setor: Escritório', 'menos de 5'], rows)
        self.assertIn(['Pedidos institucionais', 'Recebido', '1'], rows)
        self.assertEqual(rows[0][1], 'Empresa Alfa (fictícia)')
        r = self.ga.get('/painel.csv?org=2')
        self.assertIn('Empresa Alfa', r.get_data(as_text=True))  # parâmetro ignorado para gestor
        self.assertNotIn('Igreja Beta', r.get_data(as_text=True))
        self.assertIn('Igreja Beta', self.gb.get('/painel').get_data(as_text=True))
        self.assertEqual(self.members[0].get('/painel').status_code, 403)
        self.assertEqual(self.members[0].get('/painel.csv').status_code, 403)
        self.assertEqual(self.admin.get('/painel.csv?org=2').status_code, 200)
        self.assertEqual(self.admin.get('/painel').status_code, 404)
        self.assertEqual(self.ga.get('/painel?mes=2026-13').status_code, 400)
        self.assertIn('Exportação agregada', [r[0] for r in self.sql('SELECT event FROM history')])


if __name__ == '__main__':
    unittest.main()
