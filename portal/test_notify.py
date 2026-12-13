"""Bloco 07: entrega assíncrona, tentativas limitadas, deduplicação, falhas visíveis e conteúdo mínimo.
Nenhuma mensagem real é enviada: backends simulados e SMTP substituído por objeto de teste."""
import re
import time
import unittest
from unittest.mock import patch, MagicMock

from testkit import PortalCase
from portal import notify


class Failing:
    name = 'teste-falha'
    simulated = False

    def send(self, msg):
        raise ConnectionError('servidor indisponível')


class Recording:
    name = 'teste-ok'
    simulated = False

    def __init__(self):
        self.sent = []

    def send(self, msg):
        self.sent.append(dict(msg))
        return 'id-' + msg['dedup']


class Outbox(PortalCase):
    def setUp(self):
        super().setUp()
        self.admin = self.client('admin@example.org')
        self.post(self.admin, 'instituicao', name='Empresa Alfa (fictícia)', kind='Empresa')
        self.ga = self.invite(self.admin, 'manager', 1, 'GestorA')
        self.post(self.ga, 'pedido', service='Campanha')
        self.post(self.ga, 'pedido', service='Palestra')

    def states(self):
        return [r[0] for r in self.sql("SELECT state FROM message WHERE kind='pedido' ORDER BY id")]

    def test_dryrun_cli_and_no_duplicates(self):
        r = self.cli('portal-send')
        self.assertEqual(r.exit_code, 0, r.output)
        self.assertIn('simulado 2', r.output)
        self.assertEqual(self.states(), ['simulado', 'simulado'])
        r = self.cli('portal-send')
        self.assertIn('simulado 0', r.output)
        self.assertEqual(self.sql('SELECT count(*) FROM delivery')[0][0], 2)
        with self.app.connect() as c:
            self.assertFalse(notify.enqueue(c, 'pedido', 'pedido:1', 'x@example.org', 's', 'b'))

    def test_retries_limited_then_visible_and_resend(self):
        t = int(time.time())
        for i in range(notify.MAX_ATTEMPTS):
            stats = notify.deliver(self.app.connect, Failing(), now=t + i * 4000)
        self.assertEqual(self.states(), ['falhou', 'falhou'])
        self.assertEqual(self.sql("SELECT max(attempts) FROM message")[0][0], notify.MAX_ATTEMPTS)
        stats = notify.deliver(self.app.connect, Failing(), now=t + 99999)
        self.assertEqual(sum(stats.values()), 0)  # não tenta além do limite
        page = self.page(self.admin)
        self.assertIn('2 com falha', page)
        self.assertIn('ConnectionError', page)
        self.assertNotIn('servidor indisponível', page)
        mid = self.sql("SELECT id FROM message WHERE dedup='pedido:1'")[0][0]
        self.post(self.ga, 'reenviar', 403, id=mid)
        self.post(self.admin, 'reenviar', id=mid)
        rec = Recording()
        stats = notify.deliver(self.app.connect, rec, now=t + 99999)
        self.assertEqual(stats['enviado'], 1)
        self.assertEqual([m['dedup'] for m in rec.sent], ['pedido:1'])
        self.assertEqual(self.sql("SELECT result FROM delivery WHERE message=? ORDER BY id DESC", mid)[0][0], 'enviado')

    def test_backoff_waits_between_attempts(self):
        t = int(time.time())
        notify.deliver(self.app.connect, Failing(), now=t)
        rec = Recording()
        notify.deliver(self.app.connect, rec, now=t + 10)
        self.assertEqual(rec.sent, [])
        notify.deliver(self.app.connect, rec, now=t + 61)
        self.assertEqual(len(rec.sent), 2)

    def test_reset_body_removed_and_expiry(self):
        c = self.app.test_client()
        c.get('/recuperar')
        self.post(c, 'recuperar', email='gestora@example.org')
        notify.deliver(self.app.connect, Recording())
        self.assertIsNone(self.sql("SELECT body FROM message WHERE kind='reset'")[0][0])
        self.post(c, 'recuperar', email='gestora@example.org')
        notify.deliver(self.app.connect, Failing())
        rec = Recording()
        notify.deliver(self.app.connect, rec, now=time.time() + notify.RESET_TTL + 10)
        self.assertFalse([m for m in rec.sent if m['kind'] == 'reset'])
        row = self.sql("SELECT state,body FROM message WHERE kind='reset' ORDER BY id DESC")[0]
        self.assertEqual((row[0], row[1]), ('expirado', None))

    def test_smtp_backend_minimal_and_allowlist(self):
        env = dict(PORTAL_SMTP_HOST='smtp.example.org', PORTAL_MAIL_FROM='portal@example.org', PORTAL_MAIL_ALLOW='example.org')
        smtp = notify.Smtp(env)
        msg = dict(dedup='pedido:1', recipient='rafahmedbr@gmail.com', subject='s', body='b', kind='pedido')
        with patch('smtplib.SMTP') as server:
            with self.assertRaises(PermissionError):
                smtp.send(msg)
            server.assert_not_called()
            instance = MagicMock()
            server.return_value = instance
            instance.__enter__.return_value = instance
            body = self.sql("SELECT body,subject FROM message WHERE dedup='pedido:1'")[0]
            smtp.send(dict(msg, recipient='caixa-teste@example.org', body=body[0], subject=body[1]))
            sent = instance.send_message.call_args[0][0]
            self.assertEqual(sent['To'], 'caixa-teste@example.org')
            self.assertIn('pedido-1', sent['Message-ID'])
            text = sent.get_content()
            self.assertRegex(text, r'RM1\b.*https://portal\.example\.org/portal/pedido/1')
            self.assertNotIn('Campanha', text + sent['Subject'])
            instance.starttls.assert_called_once()
        with self.assertRaises(RuntimeError):
            notify.Smtp({})

    def test_send_test_command(self):
        r = self.cli('portal-send-test', 'caixa-teste@example.org')
        self.assertEqual(r.exit_code, 0, r.output)
        self.assertEqual(self.sql("SELECT recipient FROM message WHERE kind='teste'")[0][0], 'caixa-teste@example.org')


if __name__ == '__main__':
    unittest.main()
