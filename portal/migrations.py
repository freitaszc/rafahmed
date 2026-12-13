"""Migrações versionadas do portal (esquema rafah_portal no PostgreSQL ou arquivo SQLite de teste).

Cada versão é aplicada uma única vez, em transação, e registrada em schema_version.
A versão 1 reproduz o esquema de homologação anterior com IF NOT EXISTS, para que
bases já inicializadas por init-portal sejam adotadas sem perda de dados.
Nunca editar uma versão já publicada: acrescentar uma nova.
"""
import time

PK = '{pk}'

MIGRATIONS = [
    (1, 'esquema de homologação', [
        f"CREATE TABLE IF NOT EXISTS org(id {PK},name TEXT NOT NULL {{nocase}},kind TEXT NOT NULL)",
        "{org_lower}",
        f"""CREATE TABLE IF NOT EXISTS account(id {PK},name TEXT NOT NULL,email TEXT UNIQUE NOT NULL,
 password TEXT NOT NULL,role TEXT NOT NULL,org INTEGER REFERENCES org,active INTEGER DEFAULT 1,version INTEGER DEFAULT 1,
 CHECK((role IN ('member','manager') AND org IS NOT NULL) OR (role IN ('admin','staff') AND org IS NULL)))""",
        """CREATE TABLE IF NOT EXISTS invite(hash TEXT PRIMARY KEY,email TEXT,org INTEGER REFERENCES org,role TEXT,
 creator INTEGER REFERENCES account,version INTEGER,expires INTEGER)""",
        f"""CREATE TABLE IF NOT EXISTS ticket(id {PK},owner INTEGER REFERENCES account,org INTEGER REFERENCES org,
 kind TEXT,service TEXT,state TEXT DEFAULT 'Recebido',staff INTEGER REFERENCES account,slot TEXT,created TEXT DEFAULT CURRENT_TIMESTAMP)""",
        "CREATE UNIQUE INDEX IF NOT EXISTS staff_time ON ticket(staff,slot) WHERE state='Agendado'",
        "CREATE UNIQUE INDEX IF NOT EXISTS person_time ON ticket(owner,slot) WHERE state='Agendado' AND kind='individual'",
        f"CREATE TABLE IF NOT EXISTS history(id {PK},actor INTEGER,event TEXT,org INTEGER,target INTEGER,created TEXT DEFAULT CURRENT_TIMESTAMP)",
        "CREATE TABLE IF NOT EXISTS outbox(ticket INTEGER PRIMARY KEY REFERENCES ticket,sent TEXT)",
        """CREATE TABLE IF NOT EXISTS directory_link(
 org INTEGER PRIMARY KEY REFERENCES org(id), company INTEGER NOT NULL UNIQUE,
 created TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)""",
    ]),
    (2, 'autenticação, recuperação e notificações', [
        "ALTER TABLE account ADD COLUMN totp TEXT",
        "ALTER TABLE account ADD COLUMN totp_step INTEGER DEFAULT 0",
        f"CREATE TABLE attempt(id {PK},key TEXT NOT NULL,at INTEGER NOT NULL)",
        "CREATE INDEX attempt_key ON attempt(key,at)",
        "CREATE TABLE reset(hash TEXT PRIMARY KEY,account INTEGER NOT NULL REFERENCES account,expires INTEGER NOT NULL,used INTEGER NOT NULL DEFAULT 0)",
        f"""CREATE TABLE message(id {PK},kind TEXT NOT NULL,dedup TEXT NOT NULL UNIQUE,recipient TEXT NOT NULL,
 subject TEXT NOT NULL,body TEXT,state TEXT NOT NULL DEFAULT 'pendente',attempts INTEGER NOT NULL DEFAULT 0,
 next_at INTEGER NOT NULL DEFAULT 0,last_error TEXT,created INTEGER NOT NULL,sent_at INTEGER)""",
        "CREATE INDEX message_queue ON message(state,next_at)",
        f"""CREATE TABLE delivery(id {PK},message INTEGER NOT NULL REFERENCES message,at INTEGER NOT NULL,
 backend TEXT NOT NULL,result TEXT NOT NULL,detail TEXT)""",
    ]),
    (3, 'estrutura institucional, contratos e importação', [
        f"""CREATE TABLE unit(id {PK},org INTEGER NOT NULL REFERENCES org,kind TEXT NOT NULL
 CHECK(kind IN ('Unidade','Setor','Grupo','Programa')),name TEXT NOT NULL,active INTEGER NOT NULL DEFAULT 1)""",
        "CREATE UNIQUE INDEX unit_name ON unit(org,kind,lower(name))",
        f"""CREATE TABLE contract(id {PK},org INTEGER NOT NULL REFERENCES org,code TEXT NOT NULL,starts TEXT NOT NULL,
 ends TEXT NOT NULL,responsible TEXT,active INTEGER NOT NULL DEFAULT 1,created INTEGER NOT NULL,CHECK(starts<=ends))""",
        "CREATE UNIQUE INDEX contract_code ON contract(org,code)",
        """CREATE TABLE contract_service(contract INTEGER NOT NULL REFERENCES contract,service TEXT NOT NULL,
 quota INTEGER CHECK(quota IS NULL OR quota>0),PRIMARY KEY(contract,service))""",
        "ALTER TABLE account ADD COLUMN unit INTEGER REFERENCES unit",
        "ALTER TABLE invite ADD COLUMN unit INTEGER REFERENCES unit",
        "ALTER TABLE account ADD COLUMN title TEXT",
        "ALTER TABLE invite ADD COLUMN title TEXT",
        f"""CREATE TABLE import_batch(id {PK},token TEXT NOT NULL UNIQUE,org INTEGER NOT NULL REFERENCES org,
 creator INTEGER NOT NULL REFERENCES account,created INTEGER NOT NULL,rows TEXT NOT NULL)""",
    ]),
]

LATEST = MIGRATIONS[-1][0]


def render(sql, pg):
    return sql.format(
        pk='SERIAL PRIMARY KEY' if pg else 'INTEGER PRIMARY KEY',
        nocase='' if pg else 'UNIQUE COLLATE NOCASE',
        org_lower='CREATE UNIQUE INDEX IF NOT EXISTS org_lower ON org(lower(name))' if pg
        else 'SELECT 1',
    )


def is_pg(conn):
    return conn.__class__.__name__ == 'Store'


def ensure_table(conn, pg):
    if pg:
        conn.execute('CREATE SCHEMA IF NOT EXISTS rafah_portal')
    conn.execute('CREATE TABLE IF NOT EXISTS schema_version(version INTEGER PRIMARY KEY,name TEXT NOT NULL,applied INTEGER NOT NULL)')


def current(conn):
    """Versão aplicada, ou 0 se o esquema ainda não existe. Não cria nada."""
    try:
        row = conn.execute('SELECT max(version) FROM schema_version').fetchone()
    except Exception:
        if is_pg(conn):
            conn.conn.rollback()
        return 0
    return row[0] or 0


def upgrade(conn, target=None, log=print):
    pg = is_pg(conn)
    ensure_table(conn, pg)
    conn.commit()
    conn.execute('BEGIN IMMEDIATE')
    applied = current(conn)
    for version, name, statements in MIGRATIONS:
        if version <= applied or (target and version > target):
            continue
        for sql in statements:
            conn.execute(render(sql, pg))
        conn.execute('INSERT INTO schema_version(version,name,applied) VALUES(?,?,?)',
                     (version, name, int(time.time())))
        log(f'Migração {version} aplicada: {name}')
    conn.commit()
    return current(conn)
