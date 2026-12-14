"""Conexão exclusiva do portal. Sem pesquisa de tabelas do sistema clínico."""
import psycopg2
from psycopg2.extras import DictCursor

class Store:
    def __init__(self,url):
        self.conn=psycopg2.connect(url,connect_timeout=5)
        try:
            with self.conn.cursor() as cur:
                cur.execute("SET search_path TO rafah_portal")
                cur.execute("SET statement_timeout TO 10000")
            self.conn.commit()
        except Exception:
            self.conn.close()
            raise
    def __enter__(self):
        return self
    def __exit__(self,kind,value,tb):
        try:
            if not kind:
                self.commit()
        finally:
            self.close()
    def close(self):
        self.conn.close()
    def commit(self):
        self.conn.commit()
    def executescript(self,sql):
        self.execute('CREATE SCHEMA IF NOT EXISTS rafah_portal')
        self.execute(sql.replace('id INTEGER PRIMARY KEY','id SERIAL PRIMARY KEY').replace(
            'name TEXT NOT NULL UNIQUE COLLATE NOCASE','name TEXT NOT NULL'))
        self.execute('CREATE UNIQUE INDEX IF NOT EXISTS org_lower ON org(lower(name))')
    def execute(self,sql,args=()):
        cur=self.conn.cursor(cursor_factory=DictCursor)
        if sql=='BEGIN IMMEDIATE':
            # Serialize short writes in the pilot, including one-time activation.
            cur.execute('SELECT pg_advisory_xact_lock(84211059)')
        else:
            cur.execute(sql.replace('?','%s'),args)
        return cur
