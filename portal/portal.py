"""Portal institucional RAFAHMED. Aplicação Flask separada; não utiliza o banco clínico."""
import os
import logging
import secrets
import sqlite3
import time
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo
import click
from flask import Flask, request, g, session, abort, redirect, render_template, flash, url_for
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.middleware.proxy_fix import ProxyFix

if __package__:
    from . import directory, migrations, security, notify
    from .config import check_app
else:
    import directory, migrations, security, notify
    from config import check_app

log=logging.getLogger('rafah_portal')

PERSONAL = ('Clínica geral','Psicologia','Psiquiatria','Orientação')
GROUP = ('Campanha','Treinamento','Palestra','Relatório institucional','Apoio à NR-1')
ROLES = {'admin':'Administração RAFAHMED', 'manager':'Gestão institucional', 'staff':'Profissional', 'member':'Participante'}
PRIVILEGED = ('admin','staff')
PUBLIC = ('login','activate','static','verify','recover','reset_password')
SMALL_BODY = 32*1024

def db():
    return g.conn

def one(sql,*args):
    return db().execute(sql,args).fetchone()

def now():
    return int(datetime.now(timezone.utc).timestamp())

digest = security.digest

def required(k,n=100):
    v=request.form.get(k,'').strip()
    if not v or len(v)>n:
        abort(400)
    return v

def audit(event,org,target,actor=None):
    """Registro de auditoria: somente identificadores internos e o tipo de evento, sem e-mail, senha ou conteúdo."""
    db().execute('INSERT INTO history(actor,event,org,target) VALUES(?,?,?,?)',
                 (actor if actor is not None else (g.user['id'] if g.get('user') else None),event,org,target))

def client_ip():
    return request.remote_addr or 'desconhecido'

def create_app(config=None):
    app=Flask(__name__)
    env=os.environ
    app.config.update(SECRET_KEY=env.get('PORTAL_SECRET'),DATABASE=env.get('PORTAL_DATABASE_URL') or os.path.join(app.instance_path,'portal.sqlite'),
                      SESSION_COOKIE_NAME='rafah_portal',SESSION_COOKIE_SECURE=True,SESSION_COOKIE_HTTPONLY=True,
                      SESSION_COOKIE_SAMESITE='Lax',PERMANENT_SESSION_LIFETIME=timedelta(minutes=30),MAX_CONTENT_LENGTH=2*1024*1024,
                      PORTAL_MODE=(env.get('RAFAH_PORTAL_MODE') or '').strip().lower() or ('stage' if env.get('RAFAH_PORTAL_STAGE')=='1' else 'local'),
                      REQUIRE_TOTP=True,SESSION_ABSOLUTE=12*3600,LOGIN_LIMIT=5,LOGIN_WINDOW=900,IP_LIMIT=30,
                      TOTP_LIMIT=5,TOTP_CLOCK=time.time,RESET_LIMIT=3,RESET_TTL=1800,INVITE_TTL=86400,
                      BASE_URL=(env.get('PORTAL_BASE_URL') or '').rstrip('/') or None,
                      NOTIFY_TO=env.get('PORTAL_NOTIFY_TO','rafahmedbr@gmail.com'))
    app.config.update(config or {})
    app.debug=False
    if not app.secret_key or len(app.secret_key)<32:
        raise RuntimeError('Configure PORTAL_SECRET independente com pelo menos 32 caracteres.')
    production=app.config['PORTAL_MODE']=='production'
    if production:
        problems=check_app(app)
        if problems:
            raise RuntimeError(' '.join(problems))
        app.wsgi_app=ProxyFix(app.wsgi_app,x_for=1,x_proto=1)
    pg=app.config['DATABASE'].startswith(('postgresql://','postgres://'))
    errors=(sqlite3.IntegrityError,)
    if pg:
        import psycopg2
        if __package__:
            from .pgstore import Store
        else:
            from pgstore import Store
        errors+=(psycopg2.IntegrityError,)
    else:
        os.makedirs(os.path.dirname(os.path.abspath(app.config['DATABASE'])),exist_ok=True)
    def connect():
        if pg:
            return Store(app.config['DATABASE'])
        c=sqlite3.connect(app.config['DATABASE'],timeout=10)
        c.row_factory=sqlite3.Row
        c.execute('PRAGMA foreign_keys=ON')
        return c
    app.connect=connect
    app.integrity_errors=errors

    def link(endpoint,**values):
        """Link absoluto para mensagens. Em produção usa somente PORTAL_BASE_URL (sem confiar no Host da requisição)."""
        base=app.config['BASE_URL']
        if base:
            return base+url_for(endpoint,**values)[len(request.script_root):]
        return url_for(endpoint,_external=True,**values)
    app.link=link

    directory.register(app,connect)

    @app.cli.command('migrate-portal')
    def migrate_cmd():
        """Aplica as migrações versionadas pendentes."""
        with connect() as c:
            v=migrations.upgrade(c,log=click.echo)
        click.echo(f'Esquema do portal na versão {v}.')

    @app.cli.command('portal-status')
    def status_cmd():
        """Teste de inicialização: confere conexão e versão do esquema sem alterar nada."""
        with connect() as c:
            v=migrations.current(c)
        click.echo(f'Esquema {v}/{migrations.LATEST}.')
        if v!=migrations.LATEST:
            raise click.ClickException('Migrações pendentes. Execute migrate-portal.')

    @app.cli.command('init-portal')
    @click.argument('email')
    @click.option('--name',default='Administração RAFAHMED',show_default=True)
    @click.password_option()
    def init(email,name,password):
        """Cria o primeiro administrador. A senha é pedida no terminal; o segundo fator é cadastrado no primeiro acesso."""
        if len(password)<12:
            raise click.ClickException('Use 12 caracteres ou mais.')
        if '@' not in email or len(email)>160:
            raise click.ClickException('E-mail inválido.')
        with connect() as c:
            migrations.upgrade(c,log=lambda m:None)
            c.execute('BEGIN IMMEDIATE')
            if c.execute("SELECT 1 FROM account WHERE role='admin'").fetchone():
                raise click.ClickException('Administrador já cadastrado.')
            c.execute("INSERT INTO account(name,email,password,role) VALUES(?,?,?,'admin')",
                      (name.strip()[:100] or 'Administração RAFAHMED',email.lower(),generate_password_hash(password)))
        click.echo('Administrador criado. Cadastre o segundo fator no primeiro acesso.')

    @app.cli.command('reset-totp')
    @click.argument('email')
    def reset_totp(email):
        """Remove o segundo fator de uma conta (uso pelo console seguro, após conferir a identidade)."""
        with connect() as c:
            c.execute('BEGIN IMMEDIATE')
            row=c.execute('SELECT id,org FROM account WHERE email=?',(email.lower(),)).fetchone()
            if not row:
                raise click.ClickException('Conta não encontrada.')
            c.execute('UPDATE account SET totp=NULL,totp_step=0,version=version+1 WHERE id=?',(row[0],))
            c.execute("INSERT INTO history(actor,event,org,target) VALUES(0,'Segundo fator redefinido (console)',?,?)",(row[1],row[0]))
        click.echo('Segundo fator removido. Será cadastrado novamente no próximo acesso.')

    @app.cli.command('upgrade-directory')
    def upgrade_directory():
        with connect() as c:
            migrations.upgrade(c,log=click.echo)

    @app.before_request
    def prepare():
        if production and not request.is_secure:
            return redirect(request.url.replace('http://','https://',1),301)
        if request.endpoint!='import_people' and (request.content_length or 0)>SMALL_BODY:
            abort(413)
        g.conn=connect()
        g.user=None
        if request.method=='POST':
            if not session.get('csrf') or not secrets.compare_digest(session['csrf'].encode(),request.form.get('csrf','').encode()):
                abort(403)
            db().execute('BEGIN IMMEDIATE')
        session.setdefault('csrf',secrets.token_hex(24))
        if session.get('uid'):
            u=one('SELECT id,name,role,org,version FROM account WHERE id=? AND active=1 AND version=?',
                  session.get('uid'),session.get('version'))
            fresh=session.get('at',0)+app.config['SESSION_ABSOLUTE']>now()
            mfa=session.get('mfa') or not (app.config['REQUIRE_TOTP'] and u and u['role'] in PRIVILEGED)
            if u and fresh and mfa:
                g.user=u
            else:
                session.pop('uid',None)
        if request.endpoint not in PUBLIC and not g.user:
            return redirect(url_for('login'))

    @app.after_request
    def protect(response):
        response.headers.update({'Cache-Control':'no-store','Referrer-Policy':'no-referrer','X-Content-Type-Options':'nosniff',
          'Content-Security-Policy':"default-src 'self'; style-src 'self' 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"})
        if production:
            response.headers['Strict-Transport-Security']='max-age=31536000'
        return response

    @app.teardown_request
    def close(exc):
        if 'conn' in g:
            g.conn.close()

    def finish_login(u):
        session.clear()
        session.permanent=True
        session.update(uid=u['id'],version=u['version'],at=now(),mfa=u['role'] in PRIVILEGED,csrf=secrets.token_hex(24))
        audit('Login',None,u['id'],actor=u['id'])
        db().commit()
        return redirect(url_for('home'))

    @app.route('/entrar',methods=['GET','POST'])
    def login():
        if request.method=='POST':
            email=required('email',160).lower()
            password=required('password',256)
            limit=security.Limiter(db(),now())
            keys=('login:'+digest(email),'ip:'+digest(client_ip()))
            if limit.blocked(keys[0],app.config['LOGIN_LIMIT'],app.config['LOGIN_WINDOW']) or \
               limit.blocked(keys[1],app.config['IP_LIMIT'],app.config['LOGIN_WINDOW']):
                audit('Bloqueio por tentativas',None,None,actor=0)
                db().commit()
                flash('Muitas tentativas. Aguarde 15 minutos ou use Esqueci minha senha.')
                return render_template('portal.html',mode='login'),429
            u=one('SELECT * FROM account WHERE email=? AND active=1',email)
            if u and check_password_hash(u['password'],password):
                limit.clear(keys[0])
                if app.config['REQUIRE_TOTP'] and u['role'] in PRIVILEGED:
                    session.clear()
                    session.update(pending=u['id'],pending_version=u['version'],pending_at=now(),csrf=secrets.token_hex(24))
                    if not u['totp']:
                        session['enroll']=security.new_totp_secret()
                    db().commit()
                    return redirect(url_for('verify'))
                return finish_login(u)
            for k in keys:
                limit.fail(k)
            audit('Falha de login',None,u['id'] if u else None,actor=0)
            limit.purge()
            db().commit()
            flash('Confira o e-mail e a senha ou verifique se o acesso está ativo.')
        return render_template('portal.html',mode='login')

    @app.route('/verificar',methods=['GET','POST'])
    def verify():
        uid=session.get('pending')
        if not uid or session.get('pending_at',0)+300<now():
            session.clear()
            flash('Entre novamente.')
            return redirect(url_for('login'))
        u=one('SELECT * FROM account WHERE id=? AND active=1 AND version=?',uid,session.get('pending_version'))
        if not u:
            session.clear()
            return redirect(url_for('login'))
        secret=u['totp'] or session.get('enroll')
        if request.method=='POST':
            limit=security.Limiter(db(),now())
            key='totp:'+str(u['id'])
            if limit.blocked(key,app.config['TOTP_LIMIT'],app.config['LOGIN_WINDOW']):
                session.clear()
                audit('Bloqueio do segundo fator',None,u['id'],actor=0)
                db().commit()
                flash('Muitas tentativas no segundo fator. Aguarde 15 minutos.')
                return redirect(url_for('login'))
            step=security.verify_totp(secret,request.form.get('code',''),u['totp_step'] or 0,at=app.config['TOTP_CLOCK']())
            if step:
                if not u['totp']:
                    db().execute('UPDATE account SET totp=? WHERE id=?',(secret,u['id']))
                    audit('Segundo fator cadastrado',None,u['id'],actor=u['id'])
                db().execute('UPDATE account SET totp_step=? WHERE id=?',(step,u['id']))
                limit.clear(key)
                return finish_login(u)
            limit.fail(key)
            audit('Falha no segundo fator',None,u['id'],actor=0)
            db().commit()
            flash('Código inválido ou já utilizado. Use o código atual do aplicativo autenticador.')
        enroll=None if u['totp'] else dict(secret=secret,uri=security.provisioning_uri(secret,u['email']))
        return render_template('portal.html',mode='verify',enroll=enroll)

    @app.route('/recuperar',methods=['GET','POST'])
    def recover():
        if request.method=='POST':
            email=required('email',160).lower()
            limit=security.Limiter(db(),now())
            keys=('reset:'+digest(email),'resetip:'+digest(client_ip()))
            if not (limit.blocked(keys[0],app.config['RESET_LIMIT'],3600) or limit.blocked(keys[1],app.config['IP_LIMIT'],3600)):
                for k in keys:
                    limit.fail(k)
                u=one('SELECT id,email FROM account WHERE email=? AND active=1',email)
                if u:
                    token=secrets.token_urlsafe(32)
                    db().execute('INSERT INTO reset(hash,account,expires) VALUES(?,?,?)',(digest(token),u['id'],now()+app.config['RESET_TTL']))
                    notify.enqueue(db(),'reset','reset:'+digest(token),u['email'],'RAFAHMED: redefinição de senha',
                        'Para criar uma nova senha do portal RAFAHMED, acesse em até 30 minutos:\n'
                        +link('reset_password',t=token)+'\n\nSe não foi você, ignore esta mensagem.')
                    audit('Recuperação solicitada',None,u['id'],actor=0)
            db().commit()
            flash('Se o e-mail estiver cadastrado e ativo, enviaremos um link válido por 30 minutos.')
            return redirect(url_for('login'))
        return render_template('portal.html',mode='recover')

    @app.route('/redefinir',methods=['GET','POST'])
    def reset_password():
        if request.method=='POST':
            token=required('t',100)
            password=required('password',256)
            if len(password)<12 or password!=request.form.get('confirm',''):
                flash('A senha deve ter 12 caracteres ou mais e as duas digitações devem ser iguais.')
                return render_template('portal.html',mode='reset',token=token),400
            r=one('''SELECT r.hash,a.id,a.org FROM reset r JOIN account a ON a.id=r.account
                     WHERE r.hash=? AND r.used=0 AND r.expires>? AND a.active=1''',digest(token),now())
            if not r:
                abort(400)
            db().execute('UPDATE account SET password=?,version=version+1 WHERE id=?',(generate_password_hash(password),r['id']))
            db().execute('UPDATE reset SET used=1 WHERE account=?',(r['id'],))
            audit('Senha redefinida',None,r['id'],actor=r['id'])
            db().commit()
            session.clear()
            flash('Senha alterada. As sessões anteriores foram encerradas. Entre novamente.')
            return redirect(url_for('login'))
        return render_template('portal.html',mode='reset',token=request.args.get('t','')[:100])

    @app.post('/sair')
    def logout():
        session.clear()
        return redirect(url_for('login'))

    @app.post('/sessoes')
    def end_sessions():
        """Encerra todas as sessões da própria conta (inclusive esta)."""
        db().execute('UPDATE account SET version=version+1 WHERE id=?',(g.user['id'],))
        audit('Sessões encerradas',None,g.user['id'])
        db().commit()
        session.clear()
        flash('Todas as sessões foram encerradas.')
        return redirect(url_for('login'))

    @app.route('/ativar',methods=['GET','POST'])
    def activate():
        if request.method=='POST':
            t=one("""SELECT i.* FROM invite i JOIN account a ON a.id=i.creator
                WHERE i.hash=? AND i.expires>? AND a.active=1 AND i.version=a.version""",digest(required('code')),now())
            password=required('password',256)
            if not t or len(password)<12 or t['email']!=required('email',160).lower() or one('SELECT id FROM account WHERE email=?',t['email']):
                abort(400)
            uid=db().execute('INSERT INTO account(name,email,password,org,role) VALUES(?,?,?,?,?) RETURNING id',
                (required('name'),t['email'],generate_password_hash(password),t['org'],t['role'])).fetchone()[0]
            db().execute('DELETE FROM invite WHERE email=?',(t['email'],))
            db().execute("INSERT INTO history(actor,event,org,target) VALUES(?,'Ativação',?,?)",(uid,t['org'],uid))
            db().commit()
            session.clear()
            flash('Acesso ativado. Entre com seu e-mail.')
            return redirect(url_for('login'))
        return render_template('portal.html',mode='activate')

    @app.get('/')
    def home():
        u=g.user
        role=u['role']
        orgs=people=staff=events=links=[]
        q=request.args.get('q','').strip()[:100]
        if role in ('admin','manager'):
            orgs=db().execute('SELECT * FROM org WHERE ? OR id=? ORDER BY name',(role=='admin',u['org'])).fetchall()
            scope=request.args.get('org',type=int) if role=='admin' else u['org']
            people=db().execute("""SELECT a.id,a.name,a.email,a.role,a.active,o.name institution FROM account a LEFT JOIN org o ON o.id=a.org
                WHERE (? OR (a.org=? AND a.role='member')) AND (? IS NULL OR a.org=?)
                AND lower(a.name||' '||a.email||' '||coalesce(o.name,'')) LIKE lower(?) ESCAPE '!' ORDER BY a.name LIMIT 200""",
                (role=='admin',u['org'],scope,scope,'%'+q.replace('!','!!').replace('%','!%').replace('_','!_')+'%')).fetchall()
            events=db().execute("""SELECT h.event,h.created,a.name actor,b.name target FROM history h
                JOIN account a ON h.actor=a.id JOIN account b ON h.target=b.id
                WHERE (? OR (h.org=? AND b.role='member')) AND (? IS NULL OR h.org=?) ORDER BY h.id DESC LIMIT 30""",
                (role=='admin',u['org'],scope,scope)).fetchall()
        if role=='admin':
            links=db().execute('''SELECT o.id,o.name,o.kind,l.company FROM org o
                 LEFT JOIN directory_link l ON l.org=o.id ORDER BY o.name''').fetchall()
            staff=db().execute("SELECT id,name FROM account WHERE role='staff' AND active=1").fetchall()
        where,args={'admin':('1=1',()),'manager':("t.org=? AND t.kind='institution'",(u['org'],)),
                    'staff':('t.staff=?',(u['id'],)),'member':('t.owner=?',(u['id'],))}[role]
        tickets=db().execute("""SELECT t.*,a.name requester,o.name institution,s.name professional FROM ticket t
                  JOIN account a ON t.owner=a.id JOIN org o ON o.id=t.org LEFT JOIN account s ON t.staff=s.id WHERE """
                  +where+' ORDER BY t.id DESC',args).fetchall()
        return render_template('portal.html',mode='home',links=links,roles=ROLES,orgs=orgs,people=people,staff=staff,tickets=tickets,
                               events=events,services=GROUP if role=='manager' else PERSONAL,q=q)

    @app.post('/<action>')
    def change(action):
        u=g.user
        role=u['role']
        if action=='instituicao' and role=='admin':
            kind=required('kind')
            if kind not in ('Empresa','Igreja'):
                abort(400)
            if not db().execute('INSERT INTO org(name,kind) VALUES(?,?) ON CONFLICT DO NOTHING',(required('name'),kind)).rowcount:
                abort(409)
        elif action=='convidar' and role in ('manager','admin'):
            target='member' if role=='manager' else required('role')
            if target not in ('manager','member','staff'):
                abort(403)
            org=u['org'] if role=='manager' else request.form.get('org',type=int)
            if target=='staff':
                org=None
            elif not one('SELECT id FROM org WHERE id=?',org):
                abort(400)
            email=required('email',160).lower()
            if '@' not in email or one('SELECT id FROM account WHERE email=?',email):
                abort(400)
            code=secrets.token_urlsafe(24)
            db().execute('DELETE FROM invite WHERE email=? AND (org=? OR (org IS NULL AND ? IS NULL)) AND role=?',(email,org,org,target))
            db().execute('INSERT INTO invite VALUES(?,?,?,?,?,?,?)',(digest(code),email,org,target,u['id'],u['version'],now()+app.config['INVITE_TTL']))
            audit('Convite gerado',org,None)
            db().commit()
            return render_template('portal.html',mode='code',code=code)
        elif action=='situacao' and role in ('admin','manager'):
            a=one('SELECT * FROM account WHERE id=?',required('id'))
            if not a or a['role']=='admin' or (role=='manager' and (u['org']!=a['org'] or a['role']!='member')):
                abort(403)
            db().execute('UPDATE account SET active=1-active,version=version+1 WHERE id=?',(a['id'],))
            audit('Desligamento' if a['active'] else 'Reativação',a['org'],a['id'])
        elif action in ('revogar','redefinir-2fa') and role=='admin':
            a=one('SELECT * FROM account WHERE id=?',required('id'))
            if not a or (a['role']=='admin' and a['id']!=u['id'] and action=='redefinir-2fa'):
                abort(403)
            if action=='revogar':
                db().execute('UPDATE account SET version=version+1 WHERE id=?',(a['id'],))
                audit('Sessões revogadas',a['org'],a['id'])
            else:
                db().execute('UPDATE account SET totp=NULL,totp_step=0,version=version+1 WHERE id=?',(a['id'],))
                audit('Segundo fator redefinido',a['org'],a['id'])
        elif action=='pedido' and role in ('member','manager'):
            service=required('service')
            if service not in (GROUP if role=='manager' else PERSONAL):
                abort(400)
            tid=db().execute('INSERT INTO ticket(owner,org,kind,service) VALUES(?,?,?,?) RETURNING id',
                (u['id'],u['org'],'institution' if role=='manager' else 'individual',service)).fetchone()[0]
            db().execute('INSERT INTO outbox(ticket) VALUES(?)',(tid,))
        elif action=='agendar' and role=='admin':
            staff=required('staff')
            if not one("SELECT id FROM account WHERE id=? AND active=1 AND role='staff'",staff):
                abort(400)
            zone=ZoneInfo('America/Sao_Paulo')
            try:
                slot=datetime.strptime(required('slot'),'%Y-%m-%dT%H:%M').replace(tzinfo=zone)
            except ValueError:
                abort(400)
            if slot<=datetime.now(zone):
                abort(400)
            try:
                changed=db().execute("""UPDATE ticket SET staff=?,slot=?,state='Agendado'
                WHERE id=? AND state='Recebido' AND owner IN (SELECT id FROM account WHERE active=1)""",
                (staff,slot.strftime('%Y-%m-%d %H:%M'),required('id'))).rowcount
            except errors:
                changed=0
            if not changed:
                abort(409)
        else:
            abort(403)
        db().commit()
        flash('Alteração registrada.')
        return redirect(url_for('home'))

    @app.errorhandler(400)
    @app.errorhandler(403)
    @app.errorhandler(409)
    @app.errorhandler(413)
    def invalid(error):
        return render_template('portal.html',mode='error',status=error.code),error.code
    return app
