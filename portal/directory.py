"""Vincula uma organização por vez, sem importar contas nem registros assistenciais."""
import os
from contextlib import closing
import click
import psycopg2

DDL = """CREATE TABLE IF NOT EXISTS directory_link(
 org INTEGER PRIMARY KEY REFERENCES org(id), company INTEGER NOT NULL UNIQUE,
 created TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)"""

def lookup(company):
    url=os.environ.get('PORTAL_DIRECTORY_URL')
    if not url:
        raise click.ClickException('Defina a conexão de leitura do diretório de homologação.')
    try:
        with closing(psycopg2.connect(url,connect_timeout=5)) as source:
            source.set_session(readonly=True)
            with source.cursor() as cursor:
                cursor.execute("SET LOCAL statement_timeout = '5s'")
                cursor.execute('SELECT id,name FROM public.companies WHERE id=%s',(company,))
                row=cursor.fetchone()
    except psycopg2.Error:
        raise click.ClickException('Diretório indisponível. Verifique a conexão e as permissões.') from None
    if not row or not row[1] or not row[1].strip() or len(row[1].strip())>100:
        raise click.ClickException('Instituição não encontrada ou nome inválido.')
    return row[1].strip()

def register(app,connect):
    @app.cli.command('link-company')
    @click.argument('company',type=click.IntRange(1,2147483647))
    @click.option('--kind',type=click.Choice(['Empresa','Igreja']),required=True)
    @click.option('--existing',type=click.IntRange(1),help='ID de organização local já conferida')
    @click.option('--apply',is_flag=True,help='Gravar somente no portal de homologação')
    def link(company,kind,existing,apply):
        name=lookup(company)
        click.echo(f'Diretório {company} | {name} | {kind}')
        if not apply:
            click.echo('Prévia. Nenhum vínculo gravado.')
            return
        with connect() as dst:
            dst.execute('BEGIN IMMEDIATE')
            dst.execute(DDL)
            current=dst.execute('SELECT org FROM directory_link WHERE company=?',(company,)).fetchone()
            if current:
                org=dst.execute('SELECT name,kind FROM org WHERE id=?',(current[0],)).fetchone()
                if org[0]!=name or org[1]!=kind or (existing and existing!=current[0]):
                    raise click.ClickException('Divergência no vínculo atual. Revise manualmente.')
                click.echo('Vínculo já existente.')
                return
            if existing:
                row=dst.execute('SELECT name,kind FROM org WHERE id=?',(existing,)).fetchone()
                if not row or row[0]!=name or row[1]!=kind or dst.execute(
                        'SELECT 1 FROM directory_link WHERE org=?',(existing,)).fetchone():
                    raise click.ClickException('Nome, tipo ou vínculo incompatível.')
                org_id=existing
            else:
                row=dst.execute('INSERT INTO org(name,kind) VALUES(?,?) ON CONFLICT DO NOTHING RETURNING id',
                                (name,kind)).fetchone()
                if not row:
                    raise click.ClickException('Nome já cadastrado. Confira o ID antes de usar --existing.')
                org_id=row[0]
            dst.execute('INSERT INTO directory_link(org,company) VALUES(?,?)',(org_id,company))
            click.echo(f'Vínculo com a instituição local {org_id} registrado.')
