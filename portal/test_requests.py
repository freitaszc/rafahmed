"""Bloco 06 e 12: pedidos de referência, visibilidade, histórico, agenda por duração e concorrência."""
import re
import threading
import unittest
from datetime import datetime, timezone

from testkit import PortalCase


class Requests(PortalCase):
    def setUp(self):
        super().setUp()
        self.admin = self.client('admin@example.org')
        self.post(self.admin, 'instituicao', name='Empresa Alfa (fictícia)', kind='Empresa')
        self.post(self.admin, 'instituicao', name='Igreja Beta (fictícia)', kind='Igreja')
        self.ga = self.invite(self.admin, 'manager', 1, 'GestorA')
        self.gb = self.invite(self.admin, 'manager', 2, 'GestorB')
        self.member = self.invite(self.ga, 'member', '', 'Participante')
        self.dora = self.invite(self.admin, 'staff', None, 'Dora', title='Medicina', confirmado='1')
        self.eva = self.invite(self.admin, 'staff', None, 'Eva', title='Psicologia', confirmado='1')
        self.ids = {n: self.sql('SELECT id FROM account WHERE email=?', n.lower() + '@example.org')[0][0]
                    for n in ('Dora', 'Eva', 'Participante')}
        # Cinco pedidos de referência: 3 institucionais da empresa, 1 da igreja e 1 consulta privada.
        for service in ('Campanha', 'Treinamento', 'Relatório institucional'):
            self.post(self.ga, 'pedido', service=service)
        self.post(self.gb, 'pedido', service='Apoio à NR-1')
        self.post(self.member, 'pedido', service='Psicologia')
        self.tid = {r[1]: r[0] for r in self.sql('SELECT id,service FROM ticket')}

    def listed(self, c):
        return set(map(int, re.findall(r'RM(\d+) ·', self.page(c))))

    def sched(self, c, tid, staff, slot, duration=60, status=302, op='agendar'):
        return self.post(c, f'pedido/{tid}/{op}', status, staff=staff, slot=slot, duration=duration)

    def test_reference_distribution_and_privacy(self):
        t = self.tid
        self.assertEqual(self.listed(self.admin), set(t.values()))
        self.assertEqual(self.listed(self.ga), {t['Campanha'], t['Treinamento'], t['Relatório institucional']})
        self.assertEqual(self.listed(self.gb), {t['Apoio à NR-1']})
        self.assertEqual(self.listed(self.member), {t['Psicologia']})
        self.assertEqual(self.listed(self.dora), set())
        self.sched(self.admin, t['Psicologia'], self.ids['Dora'], '2099-10-03T10:00')
        self.sched(self.admin, t['Treinamento'], self.ids['Eva'], '2099-10-03T10:00')
        self.assertEqual(self.listed(self.dora), {t['Psicologia']})
        self.assertEqual(self.listed(self.eva), {t['Treinamento']})
        for client, tid in [(self.ga, t['Psicologia']), (self.gb, t['Campanha']), (self.ga, t['Apoio à NR-1']),
                            (self.eva, t['Psicologia']), (self.dora, t['Treinamento']), (self.member, t['Campanha'])]:
            self.assertEqual(client.get(f'/pedido/{tid}').status_code, 403, tid)
        self.assertNotIn('Psicologia', self.page(self.ga))
        self.assertNotIn('Participante', self.page(self.ga, f'/pedido/{t["Campanha"]}'))

    def test_states_history_and_notifications(self):
        tid = self.tid['Psicologia']
        self.post(self.admin, f'pedido/{tid}/analisar')
        self.post(self.admin, f'pedido/{tid}/analisar', 409)
        self.sched(self.admin, tid, self.ids['Dora'], '2099-10-03T10:00', 45)
        self.post(self.dora, f'pedido/{tid}/concluir')
        page = self.page(self.member, f'/pedido/{tid}')
        for state in ('Recebido', 'Em análise', 'Agendado', 'Concluído'):
            self.assertIn(state, page)
        self.assertIn('03/10/2099 10:00', page)
        start = self.sql('SELECT starts,ends,duration FROM ticket WHERE id=?', tid)[0]
        self.assertEqual(start[0], int(datetime(2099, 10, 3, 13, 0, tzinfo=timezone.utc).timestamp()))
        self.assertEqual((start[1] - start[0], start[2]), (45 * 60, 45))
        self.post(self.member, f'pedido/{tid}/cancelar', 409)  # concluído não pode ser cancelado
        msgs = self.sql("SELECT recipient,subject,body FROM message WHERE kind='pedido' ORDER BY id")
        self.assertEqual(len(msgs), 5)
        for recipient, subject, body in msgs:
            self.assertEqual(recipient, 'rafahmedbr@gmail.com')
            self.assertRegex(body, r'RM\d+.*https://portal\.example\.org/portal/pedido/\d+')
            for secret in ('Psicologia', 'Participante', 'Campanha', 'Igreja', 'Empresa', 'example.org/portal/pedido/0'):
                self.assertNotIn(secret, body + subject)
        updates = self.sql("SELECT recipient,body FROM message WHERE kind='andamento'")
        self.assertTrue(updates)
        self.assertTrue(all('Psicologia' not in b for _, b in updates))

    def test_duration_overlap(self):
        t, d, e = self.tid, self.ids['Dora'], self.ids['Eva']
        self.sched(self.admin, t['Campanha'], d, '2099-10-03T10:00', 90)
        r = self.sched(self.admin, t['Relatório institucional'], d, '2099-10-03T11:00', 60, 409)
        self.assertIn('sobreposição', r.get_data(as_text=True))
        self.sched(self.admin, t['Relatório institucional'], d, '2099-10-03T11:30', 60)  # encosta no fim, sem sobrepor
        self.sched(self.admin, t['Treinamento'], [d, e], '2099-10-03T09:30', 60, 409)  # Dora ocupada
        self.sched(self.admin, t['Treinamento'], [d, e], '2099-10-03T13:00', 120)
        self.assertIn(t['Treinamento'], self.listed(self.dora))
        self.assertIn(t['Treinamento'], self.listed(self.eva))
        self.sched(self.admin, t['Psicologia'], [d, e], '2099-10-04T10:00', 60, 400)  # consulta tem um responsável
        self.sched(self.admin, t['Psicologia'], d, '2099-10-04T10:00', 33, 400)
        self.sched(self.admin, t['Psicologia'], d, '2000-01-01T10:00', 60, 400)
        # Reagendamento libera o horário anterior
        self.sched(self.admin, t['Campanha'], d, '2099-10-05T10:00', 90, op='reagendar')
        self.sched(self.admin, t['Psicologia'], d, '2099-10-03T10:00', 60)
        # Cancelamento libera o horário
        self.post(self.member, f'pedido/{t["Psicologia"]}/cancelar')
        self.assertFalse(self.sql('SELECT 1 FROM assignment WHERE ticket=? AND active=1', t['Psicologia']))
        self.sched(self.admin, t['Apoio à NR-1'], d, '2099-10-03T10:15', 30)

    def test_unavailability_and_participant_overlap(self):
        t, d, e = self.tid, self.ids['Dora'], self.ids['Eva']
        self.post(self.eva, 'agenda', slot='2099-10-03T14:00', duration=120)
        self.sched(self.admin, t['Campanha'], e, '2099-10-03T15:00', 60, 409)
        self.sched(self.admin, t['Psicologia'], d, '2099-10-03T15:00', 60)
        self.post(self.member, 'pedido', service='Psiquiatria')
        other = self.sql("SELECT id FROM ticket WHERE service='Psiquiatria'")[0][0]
        r = self.sched(self.admin, other, e, '2099-10-03T15:30', 30, 409)
        self.sched(self.admin, other, e, '2099-10-03T17:00', 30)
        self.post(self.eva, 'agenda', 409, slot='2099-10-03T17:15', duration=30)
        self.assertEqual(self.member.get('/agenda').status_code, 403)
        self.assertIn('03/10/2099 14:00', self.page(self.eva, '/agenda'))
        self.assertIn('RM', self.page(self.admin, f'/agenda?staff={d}'))

    def test_duplicate_submission_and_disabled_owner(self):
        self.post(self.member, 'pedido', service='Clínica geral')
        self.post(self.member, 'pedido', service='Clínica geral')
        self.assertEqual(self.sql("SELECT count(*) FROM ticket WHERE service='Clínica geral'")[0][0], 1)
        self.post(self.ga, 'situacao', id=self.ids['Participante'])
        self.sched(self.admin, self.tid['Psicologia'], self.ids['Dora'], '2099-10-03T10:00', 60, 409)

    def test_concurrent_scheduling(self):
        d = self.ids['Dora']
        admin2 = self.client('admin@example.org')
        clients = [(self.admin, self.tid['Campanha']), (admin2, self.tid['Treinamento'])]
        tokens = []
        for c, _ in clients:
            with c.session_transaction() as s:
                tokens.append(s['csrf'])
        barrier = threading.Barrier(2)
        codes = []

        def go(i):
            c, tid = clients[i]
            barrier.wait()
            r = c.post(f'/pedido/{tid}/agendar', data=dict(csrf=tokens[i], staff=d, slot='2099-11-01T10:00', duration=60))
            codes.append(r.status_code)

        threads = [threading.Thread(target=go, args=(i,)) for i in range(2)]
        for th in threads:
            th.start()
        for th in threads:
            th.join()
        self.assertEqual(sorted(codes), [302, 409])
        self.assertEqual(self.sql("SELECT count(*) FROM assignment WHERE staff=? AND active=1", d)[0][0], 1)


if __name__ == '__main__':
    unittest.main()
