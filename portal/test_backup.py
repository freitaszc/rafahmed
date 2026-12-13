"""Bloco 03/12: backup do esquema rafah_portal com pg_dump e restauração em banco descartável.
Executado somente com PORTAL_TEST_URL e binários pg_dump/pg_restore disponíveis (PG_BIN ou PATH)."""
import os
import shutil
import subprocess
import tempfile
import unittest

from testkit import PortalCase, PG_URL, drop_pg

BIN = os.environ.get('PG_BIN', '/usr/lib/postgresql/17/bin')


def tool(name):
    path = os.path.join(BIN, name)
    return path if os.path.exists(path) else shutil.which(name)


@unittest.skipUnless(PG_URL and tool('pg_dump') and tool('pg_restore'), 'PostgreSQL de teste ou pg_dump indisponível')
class BackupRestore(PortalCase):
    totp = False

    def test_dump_drop_restore(self):
        admin = self.client('admin@example.org')
        self.post(admin, 'instituicao', name='Empresa Alfa (fictícia)', kind='Empresa')
        ga = self.invite(admin, 'manager', 1, 'GestorA')
        self.post(ga, 'pedido', service='Campanha')
        before = {t: self.sql(f'SELECT count(*) FROM {t}')[0][0] for t in ('org', 'account', 'ticket', 'message', 'schema_version')}
        with tempfile.TemporaryDirectory() as folder:
            dump = os.path.join(folder, 'portal.dump')
            subprocess.run([tool('pg_dump'), '--schema=rafah_portal', '--format=custom', '--no-owner', '-f', dump, PG_URL], check=True)
            drop_pg(PG_URL)
            subprocess.run([tool('pg_restore'), '--no-owner', '-d', PG_URL, dump], check=True)
        after = {t: self.sql(f'SELECT count(*) FROM {t}')[0][0] for t in before}
        self.assertEqual(before, after)
        c = self.client('gestora@example.org')
        self.assertIn('Campanha', self.page(c))
        self.post(c, 'pedido', service='Palestra')  # sequências restauradas, sem colisão de ID
        self.assertEqual(self.sql('SELECT count(*) FROM ticket')[0][0], 2)
        self.assertEqual(self.cli('portal-status').exit_code, 0)


if __name__ == '__main__':
    unittest.main()
