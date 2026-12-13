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
    from . import directory, migrations, security, notify, imports
    from .config import check_app
else:
    import directory, migrations, security, notify, imports
    from config import check_app

log=logging.getLogger('rafah_portal')

PERSONAL = ('Clínica geral','Psicologia','Psiquiatria','Orientação')
GROUP = ('Campanha','Treinamento','Palestra','Relatório institucional','Apoio à NR-1')
ROLES = {'admin':'Administração RAFAHMED', 'manager':'Gestão institucional', 'staff':'Profissional', 'member':'Participante'}
PRIVILEGED = ('admin','staff')
KINDS = ('Empresa','Igreja')
UNIT_KINDS = {'Empresa':('Unidade','Setor','Grupo'),'Igreja':('Programa','Unidade')}
CHURCH_PROGRAMS = ('Comunhão','Servir','PastoreAR')
PROGRAM_TEXT = {'Comunhão':'membros e famílias','Servir':'voluntários e lideranças','PastoreAR':'pastores e famílias pastorais'}
STATES = ('Recebido','Em análise','Agendado','Concluído','Cancelado')
OPEN_STATES = ('Recebido','Em análise','Agendado')
DURATIONS = (30,45,60,90,120,180,240,480)
ZONE = ZoneInfo('America/Sao_Paulo')
STAFF_TITLES = ('Medicina','Psicologia','Psiquiatria','Enfermagem','Outra profissão de saúde')
PUBLIC = ('login','activate','static','verify','recover','reset_password','rights','rights_status')
RIGHTS = ('Confirmação e acesso aos dados','Correção de dados','Anonimização, bloqueio ou eliminação','Portabilidade',
          'Informação sobre compartilhamento','Revogação do consentimento','Revisão ou oposição a tratamento')
RIGHTS_STATES = ('Recebido','Em análise','Respondido','Encerrado')
MIN_GROUP = 5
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

def scoped_org(org_id):
    """Instituição que o usuário pode acessar. Gestor só a própria, validado no servidor em toda rota."""
    u=g.user
    if u['role']=='admin' or (u['role']=='manager' and org_id==u['org']):
        o=one('SELECT * FROM org WHERE id=?',org_id)
        if o:
            return o
        abort(404)
    abort(403)

def valid_unit(org_id,unit_id):
    if not unit_id:
        return None
    if not one('SELECT id FROM unit WHERE id=? AND org=? AND active=1',unit_id,org_id):
        abort(400)
    return unit_id

def active_contracts(org_id,day=None):
    day=day or datetime.now(ZoneInfo('America/Sao_Paulo')).strftime('%Y-%m-%d')
    return db().execute('SELECT * FROM contract WHERE org=? AND active=1 AND starts<=? AND ends>=? ORDER BY ends',
                        (org_id,day,day)).fetchall()

def check_contract(org_id,service):
    """Se a instituição tem contrato cadastrado, o serviço precisa estar contratado e dentro do limite."""
    if not one('SELECT 1 FROM contract WHERE org=? AND active=1',org_id):
        return
    for c in active_contracts(org_id):
        row=one('SELECT quota FROM contract_service WHERE contract=? AND service=?',c['id'],service)
        if not row:
            continue
        if row['quota']:
            end=(datetime.strptime(c['ends'],'%Y-%m-%d')+timedelta(days=1)).strftime('%Y-%m-%d')
            used=one("SELECT count(*) FROM ticket WHERE org=? AND service=? AND state<>'Cancelado' AND created>=? AND created<?",
                     org_id,service,c['starts'],end)[0]
            if used>=row['quota']:
                abort(409,'Limite do contrato atingido para este serviço. Fale com a RAFAHMED.')
        return
    abort(400,'Serviço não previsto no contrato vigente da instituição.')

def protocol(tid):
    return f'RM{tid}'

def ticket_event(tid,state):
    db().execute('INSERT INTO ticket_event(ticket,actor,state,created) VALUES(?,?,?,?)',(tid,g.user['id'],state,now()))

def visible_ticket(tid):
    """Pedido que o usuário pode ver. Gestor: só institucionais da própria instituição; profissional: só atribuídos;
    participante: só os próprios. Consultas individuais nunca aparecem para a gestão institucional."""
    u=g.user
    t=one("""SELECT t.*,a.name requester,o.name institution,o.kind org_kind,s.name professional FROM ticket t
             JOIN account a ON a.id=t.owner JOIN org o ON o.id=t.org LEFT JOIN account s ON s.id=t.staff WHERE t.id=?""",tid)
    if not t:
        abort(404)
    ok={'admin':True,'manager':t['kind']=='institution' and t['org']==u['org'],'member':t['owner']==u['id'],
        'staff':bool(one('SELECT 1 FROM assignment WHERE ticket=? AND staff=? AND active=1',tid,u['id']))}[u['role']]
    if not ok:
        abort(403)
    return t

def parse_slot(value):
    try:
        slot=datetime.strptime(value,'%Y-%m-%dT%H:%M').replace(tzinfo=ZONE)
    except (TypeError,ValueError):
        abort(400,'Data e horário inválidos.')
    if slot<=datetime.now(ZONE):
        abort(400,'Escolha um horário futuro (horário de Brasília).')
    return slot

def schedule(app,tid,staff_ids,slot,minutes,reschedule=False):
    """Agenda dentro da transação já aberta (BEGIN IMMEDIATE no SQLite, trava consultiva no PostgreSQL), de modo
    que a verificação de sobreposição e a gravação acontecem sem concorrência."""
    try:
        tid=int(tid)
    except (TypeError,ValueError):
        abort(400)
    t=one('SELECT t.*,a.active owner_active FROM ticket t JOIN account a ON a.id=t.owner WHERE t.id=?',tid)
    if not t:
        abort(404)
    allowed=('Agendado',) if reschedule else ('Recebido','Em análise')
    if t['state'] not in allowed or not t['owner_active']:
        abort(409,'O pedido não está em situação que permita esta operação.')
    staff_ids=list(dict.fromkeys(int(x) for x in staff_ids if str(x).isdigit()))
    if not staff_ids or (t['kind']=='individual' and len(staff_ids)!=1) or len(staff_ids)>10:
        abort(400,'Consulta individual tem um responsável; atividades institucionais aceitam um ou mais profissionais.')
    if minutes not in DURATIONS:
        abort(400,'Duração inválida.')
    start=int(slot.timestamp())
    end=start+minutes*60
    for sid in staff_ids:
        p=one("SELECT name FROM account WHERE id=? AND active=1 AND role='staff'",sid)
        if not p:
            abort(400,'Profissional inválido ou desligado.')
        clash=one("""SELECT 1 FROM assignment a JOIN ticket t ON t.id=a.ticket WHERE a.staff=? AND a.active=1
                     AND t.state='Agendado' AND a.ticket<>? AND a.starts<? AND a.ends>?""",sid,tid,end,start) or \
              one('SELECT 1 FROM unavailability WHERE staff=? AND starts<? AND ends>?',sid,end,start)
        if clash:
            abort(409,f"Horário indisponível para {p['name']}: há sobreposição com outra atividade ou bloqueio de agenda.")
    if t['kind']=='individual' and one("""SELECT 1 FROM ticket WHERE owner=? AND id<>? AND kind='individual' AND state='Agendado'
            AND starts<? AND ends>?""",t['owner'],tid,end,start):
        abort(409,'O participante já tem outro atendimento nesse horário.')
    db().execute('DELETE FROM assignment WHERE ticket=?',(tid,))
    for sid in staff_ids:
        db().execute('INSERT INTO assignment(ticket,staff,starts,ends,active) VALUES(?,?,?,?,1)',(tid,sid,start,end))
    try:
        db().execute("""UPDATE ticket SET staff=?,slot=?,starts=?,ends=?,duration=?,state='Agendado' WHERE id=?""",
                     (staff_ids[0],slot.strftime('%Y-%m-%d %H:%M'),start,end,minutes,tid))
    except app.integrity_errors:
        abort(409,'Horário indisponível.')
    ticket_event(tid,'Reagendado' if reschedule else 'Agendado')
    notify_owner(app,t)

def notify_owner(app,t):
    """Aviso ao solicitante: somente protocolo e link autenticado."""
    owner=one('SELECT email FROM account WHERE id=?',t['owner'])
    n=one('SELECT count(*) FROM ticket_event WHERE ticket=?',t['id'])[0]
    notify.enqueue(db(),'andamento',f"andamento:{t['id']}:{n}",owner['email'],f"RAFAHMED: pedido {protocol(t['id'])} atualizado",
                   f"Seu pedido {protocol(t['id'])} foi atualizado. Acompanhe em: {app.link('ticket_page',tid=t['id'])}")

def suppress(counts,minimum=MIN_GROUP):
    """Supressão de grupos pequenos: células entre 1 e minimum-1 viram None. Se só uma célula for suprimida,
    a menor célula restante também é (supressão complementar), para que o total não revele o valor por diferença."""
    out=dict(counts)
    small=[k for k,v in out.items() if 0<v<minimum]
    for k in small:
        out[k]=None
    if len(small)==1:
        rest=sorted((v,k) for k,v in out.items() if v)
        if rest:
            out[rest[0][1]]=None
    return out

def safe_cell(value):
    text='' if value is None else str(value)
    return "'"+text if text[:1] in ('=','+','-','@','\t','\r') else text

def create_invite(app,email,org,role,unit=None,title=None):
    code=secrets.token_urlsafe(24)
    db().execute('DELETE FROM invite WHERE email=? AND (org=? OR (org IS NULL AND ? IS NULL)) AND role=?',(email,org,org,role))
    db().execute('INSERT INTO invite(hash,email,org,role,creator,version,expires,unit,title) VALUES(?,?,?,?,?,?,?,?,?)',
                 (digest(code),email,org,role,g.user['id'],g.user['version'],now()+app.config['INVITE_TTL'],unit,title))
    return code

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
    if env.get('PORTAL_SURVEY_ENABLED')=='1' or app.config.get('SURVEY_ENABLED'):
        raise RuntimeError('Pesquisa de ambiente de trabalho indisponível: instrumento e manual de cálculo aprovados pendentes (bloco 08).')
    production=app.config['PORTAL_MODE']=='production'
    if production:
        problems=check_app(app)
        if problems:
            raise RuntimeError(' '.join(problems))
        hops=int(env.get('PORTAL_PROXY_HOPS','1'))
        app.wsgi_app=ProxyFix(app.wsgi_app,x_for=hops,x_proto=hops)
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

    @app.template_filter('brt')
    def brt(value):
        if value is None:
            return ''
        return datetime.fromtimestamp(int(value),ZONE).strftime('%d/%m/%Y %H:%M')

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

    @app.cli.command('portal-send')
    @click.option('--limit',default=50,show_default=True)
    @click.option('--loop',default=0,help='Repetir a cada N segundos (worker). 0 processa uma vez.')
    def send_cmd(limit,loop):
        """Entrega a fila de notificações pelo backend configurado (PORTAL_MAIL_BACKEND, padrão dryrun)."""
        backend=notify.backend_from(app.config)
        while True:
            stats=notify.deliver(connect,backend,limit)
            click.echo(f'Backend {backend.name}: '+', '.join(f'{k} {v}' for k,v in stats.items()))
            if not loop:
                break
            time.sleep(loop)

    @app.cli.command('portal-send-test')
    @click.argument('email')
    def send_test(email):
        """Enfileira uma mensagem de teste para validar a caixa de destino (sem dados de pacientes)."""
        with connect() as c:
            notify.enqueue(c,'teste',f'teste:{secrets.token_hex(6)}',email.lower(),'RAFAHMED: teste do portal',
                           'Mensagem de teste do portal institucional RAFAHMED. Nenhuma ação é necessária.')
        click.echo('Mensagem de teste enfileirada. Execute portal-send.')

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
            uid=db().execute('INSERT INTO account(name,email,password,org,role,unit,title) VALUES(?,?,?,?,?,?,?) RETURNING id',
                (required('name'),t['email'],generate_password_hash(password),t['org'],t['role'],t['unit'],t['title'])).fetchone()[0]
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
        invites=[]
        if role in ('admin','manager'):
            invites=db().execute('''SELECT i.hash,i.email,i.role,i.expires,o.name institution FROM invite i LEFT JOIN org o ON o.id=i.org
                WHERE i.expires>? AND (? OR (i.org=? AND i.role='member')) ORDER BY i.expires LIMIT 100''',
                (now(),role=='admin',u['org'])).fetchall()
        units=db().execute('SELECT id,kind,name FROM unit WHERE org=? AND active=1 ORDER BY kind,name',(u['org'],)).fetchall() if role=='manager' else []
        mail=failures=None
        if role=='admin':
            mail=dict(db().execute('SELECT state,count(*) FROM message GROUP BY state').fetchall())
            failures=[dict(id=r['id'],label=notify.label(r['dedup']),kind=r['kind'],attempts=r['attempts'],error=r['last_error'],state=r['state'])
                      for r in db().execute("SELECT * FROM message WHERE state IN ('erro','falhou') ORDER BY id DESC LIMIT 50").fetchall()]
        if role=='admin':
            links=db().execute('''SELECT o.id,o.name,o.kind,l.company FROM org o
                 LEFT JOIN directory_link l ON l.org=o.id ORDER BY o.name''').fetchall()
            staff=db().execute("SELECT id,name FROM account WHERE role='staff' AND active=1").fetchall()
        where,args={'admin':('1=1',()),'manager':("t.org=? AND t.kind='institution'",(u['org'],)),
                    'staff':('EXISTS(SELECT 1 FROM assignment x WHERE x.ticket=t.id AND x.staff=? AND x.active=1)',(u['id'],)),'member':('t.owner=?',(u['id'],))}[role]
        tickets=db().execute("""SELECT t.*,a.name requester,o.name institution,s.name professional FROM ticket t
                  JOIN account a ON t.owner=a.id JOIN org o ON o.id=t.org LEFT JOIN account s ON t.staff=s.id WHERE """
                  +where+' ORDER BY t.id DESC',args).fetchall()
        return render_template('portal.html',mode='home',links=links,roles=ROLES,orgs=orgs,people=people,staff=staff,tickets=tickets,
                               events=events,services=GROUP if role=='manager' else PERSONAL,q=q,invites=invites,units=units,
                               titles=STAFF_TITLES,now=now(),durations=DURATIONS,mail=mail,failures=failures,
                               mail_backend=app.config.get('MAIL_BACKEND') or os.environ.get('PORTAL_MAIL_BACKEND','dryrun'))

    @app.get('/instituicao/<int:oid>')
    def org_page(oid):
        o=scoped_org(oid)
        units=db().execute('SELECT u.*,(SELECT count(*) FROM account a WHERE a.unit=u.id AND a.active=1) people FROM unit u WHERE org=? ORDER BY kind,name',(oid,)).fetchall()
        contracts=db().execute('SELECT * FROM contract WHERE org=? ORDER BY starts DESC',(oid,)).fetchall()
        services={c['id']:db().execute('SELECT * FROM contract_service WHERE contract=? ORDER BY service',(c['id'],)).fetchall() for c in contracts}
        return render_template('org.html',org=o,units=units,contracts=contracts,services=services,
                               unit_kinds=UNIT_KINDS[o['kind']],programs=CHURCH_PROGRAMS,program_text=PROGRAM_TEXT,
                               all_services=PERSONAL+GROUP,roles=ROLES)

    @app.post('/instituicao/<int:oid>/unidade')
    def add_unit(oid):
        o=scoped_org(oid)
        kind=required('kind',20)
        name=required('name')
        if kind not in UNIT_KINDS[o['kind']] or (kind=='Programa' and name not in CHURCH_PROGRAMS):
            abort(400,'Tipo não permitido. Igrejas usam somente os programas Comunhão, Servir e PastoreAR.')
        try:
            db().execute('INSERT INTO unit(org,kind,name) VALUES(?,?,?)',(oid,kind,name))
        except errors:
            abort(409,'Já existe um cadastro com esse nome.')
        audit('Estrutura atualizada',oid,None)
        db().commit()
        flash('Cadastro salvo.')
        return redirect(url_for('org_page',oid=oid))

    @app.post('/instituicao/<int:oid>/contrato')
    def add_contract(oid):
        if g.user['role']!='admin':
            abort(403)
        scoped_org(oid)
        try:
            starts=datetime.strptime(required('starts',10),'%Y-%m-%d').strftime('%Y-%m-%d')
            ends=datetime.strptime(required('ends',10),'%Y-%m-%d').strftime('%Y-%m-%d')
        except ValueError:
            abort(400,'Datas inválidas.')
        if ends<starts:
            abort(400,'A vigência termina antes de começar.')
        chosen=[x for x in request.form.getlist('service') if x in PERSONAL+GROUP]
        if not chosen:
            abort(400,'Escolha ao menos um serviço contratado.')
        try:
            cid=db().execute('INSERT INTO contract(org,code,starts,ends,responsible,created) VALUES(?,?,?,?,?,?) RETURNING id',
                (oid,required('code',40),starts,ends,request.form.get('responsible','').strip()[:100] or None,now())).fetchone()[0]
        except errors:
            abort(409,'Código de contrato já cadastrado para esta instituição.')
        for service in chosen:
            quota=request.form.get('quota_'+service,type=int)
            db().execute('INSERT INTO contract_service(contract,service,quota) VALUES(?,?,?)',(cid,service,quota if quota and quota>0 else None))
        audit('Contrato cadastrado',oid,None)
        db().commit()
        flash('Contrato salvo.')
        return redirect(url_for('org_page',oid=oid))

    @app.post('/instituicao/<int:oid>/contrato/<int:cid>/encerrar')
    def end_contract(oid,cid):
        if g.user['role']!='admin':
            abort(403)
        scoped_org(oid)
        if not db().execute('UPDATE contract SET active=0 WHERE id=? AND org=?',(cid,oid)).rowcount:
            abort(404)
        audit('Contrato encerrado',oid,None)
        db().commit()
        flash('Contrato encerrado.')
        return redirect(url_for('org_page',oid=oid))

    def import_scope():
        if g.user['role']=='manager':
            return scoped_org(g.user['org'])
        if g.user['role']=='admin':
            return scoped_org(request.values.get('org',type=int))
        abort(403)

    @app.route('/importar',methods=['GET','POST'])
    def import_people():
        o=import_scope()
        if request.method=='GET':
            return render_template('import.html',org=o,stage='form')
        f=request.files.get('file')
        if not f or not f.filename:
            abort(400,'Escolha um arquivo CSV ou XLSX.')
        try:
            rows=imports.read_table(f.filename,f.read(imports.MAX_ROWS*400))
            units={imports._norm(r['name']):(r['id'],r['name']) for r in
                   db().execute('SELECT id,name FROM unit WHERE org=? AND active=1',(o['id'],)).fetchall()}
            existing={r[0] for r in db().execute('SELECT email FROM account').fetchall()}
            pending={r[0] for r in db().execute('SELECT email FROM invite WHERE expires>?',(now(),)).fetchall()}
            items=imports.parse(rows,units,existing,pending)
        except imports.ImportError_ as exc:
            flash(str(exc))
            return render_template('import.html',org=o,stage='form'),400
        import json
        token=secrets.token_urlsafe(16)
        db().execute('DELETE FROM import_batch WHERE created<?',(now()-3600,))
        db().execute('INSERT INTO import_batch(token,org,creator,created,rows) VALUES(?,?,?,?,?)',
                     (token,o['id'],g.user['id'],now(),json.dumps([dict(email=i['email'],unit=i['unit']) for i in items if i['status']=='ok'])))
        db().commit()
        return render_template('import.html',org=o,stage='preview',items=items,token=token,
                               valid=sum(i['status']=='ok' for i in items))

    @app.post('/importar/confirmar')
    def import_confirm():
        o=import_scope()
        import json
        b=one('SELECT * FROM import_batch WHERE token=? AND creator=? AND org=? AND created>?',
              required('token',40),g.user['id'],o['id'],now()-3600)
        if not b:
            abort(400,'Prévia vencida. Envie o arquivo novamente.')
        codes=[]
        for item in json.loads(b['rows']):
            if one('SELECT 1 FROM account WHERE email=?',item['email']) or one('SELECT 1 FROM invite WHERE email=? AND expires>?',item['email'],now()):
                continue
            codes.append((item['email'],create_invite(app,item['email'],o['id'],'member',valid_unit(o['id'],item['unit']))))
        db().execute('DELETE FROM import_batch WHERE id=?',(b['id'],))
        audit(f'Importação: {len(codes)} convites',o['id'],None)
        db().commit()
        return render_template('import.html',org=o,stage='codes',codes=codes,activate=link('activate'))

    @app.get('/pedido/<int:tid>')
    def ticket_page(tid):
        t=visible_ticket(tid)
        events=db().execute("""SELECT e.state,e.created,a.name actor,a.role FROM ticket_event e LEFT JOIN account a ON a.id=e.actor
                               WHERE e.ticket=? ORDER BY e.id""",(tid,)).fetchall()
        team=db().execute("""SELECT a.name FROM assignment x JOIN account a ON a.id=x.staff WHERE x.ticket=? AND x.active=1 ORDER BY a.name""",(tid,)).fetchall()
        staff=db().execute("SELECT id,name,title FROM account WHERE role='staff' AND active=1 ORDER BY name").fetchall() if g.user['role']=='admin' else []
        return render_template('ticket.html',t=t,events=events,team=team,staff=staff,durations=DURATIONS,protocol=protocol(tid),
                               link=link('ticket_page',tid=tid))

    @app.post('/pedido/<int:tid>/<op>')
    def ticket_change(tid,op):
        u=g.user
        t=visible_ticket(tid)
        role=u['role']
        if op=='analisar' and role=='admin':
            target,allowed='Em análise',('Recebido',)
        elif op=='concluir' and role in ('admin','staff'):
            target,allowed='Concluído',('Agendado',)
        elif op=='cancelar' and (role=='admin' or (t['owner']==u['id'] and role in ('member','manager'))):
            target,allowed='Cancelado',OPEN_STATES
        elif op in ('agendar','reagendar') and role=='admin':
            schedule(app,tid,request.form.getlist('staff'),parse_slot(request.form.get('slot')),
                     request.form.get('duration',60,type=int),reschedule=op=='reagendar')
            db().commit()
            flash(f'{protocol(tid)} {"reagendado" if op=="reagendar" else "agendado"}. Horário de Brasília.')
            return redirect(url_for('ticket_page',tid=tid))
        else:
            abort(403)
        if not db().execute('UPDATE ticket SET state=? WHERE id=? AND state IN ({})'.format(','.join('?'*len(allowed))),
                            (target,tid)+tuple(allowed)).rowcount:
            abort(409,'O pedido mudou de situação. Atualize a página.')
        if target=='Cancelado':
            db().execute('UPDATE assignment SET active=0 WHERE ticket=?',(tid,))
        ticket_event(tid,target)
        notify_owner(app,t)
        db().commit()
        flash(f'{protocol(tid)}: {target}.')
        return redirect(url_for('ticket_page',tid=tid) if target!='Cancelado' or role=='admin' else url_for('home'))

    @app.route('/agenda',methods=['GET','POST'])
    def agenda():
        """Agenda do profissional: atividades atribuídas e bloqueios de indisponibilidade."""
        u=g.user
        if u['role'] not in ('staff','admin'):
            abort(403)
        who=request.values.get('staff',type=int) if u['role']=='admin' else u['id']
        if request.method=='POST':
            if u['role']!='staff':
                abort(403)
            if request.form.get('remove'):
                db().execute('DELETE FROM unavailability WHERE id=? AND staff=?',(request.form.get('remove',type=int),u['id']))
            else:
                slot=parse_slot(request.form.get('slot'))
                minutes=request.form.get('duration',60,type=int)
                if minutes not in DURATIONS:
                    abort(400,'Duração inválida.')
                start=int(slot.timestamp())
                if one("""SELECT 1 FROM assignment a JOIN ticket t ON t.id=a.ticket WHERE a.staff=? AND a.active=1 AND t.state='Agendado'
                          AND a.starts<? AND a.ends>?""",u['id'],start+minutes*60,start):
                    abort(409,'Há atividade agendada nesse período. Peça reagendamento à central.')
                db().execute('INSERT INTO unavailability(staff,starts,ends) VALUES(?,?,?)',(u['id'],start,start+minutes*60))
            db().commit()
            flash('Agenda atualizada.')
            return redirect(url_for('agenda'))
        items=db().execute("""SELECT t.id,t.service,t.kind,t.state,x.starts,x.ends,o.name institution FROM assignment x
            JOIN ticket t ON t.id=x.ticket JOIN org o ON o.id=t.org WHERE x.staff=? AND x.active=1 ORDER BY x.starts""",(who,)).fetchall()
        blocks=db().execute('SELECT * FROM unavailability WHERE staff=? AND ends>? ORDER BY starts',(who,now())).fetchall()
        staff=db().execute("SELECT id,name FROM account WHERE role='staff' ORDER BY name").fetchall() if u['role']=='admin' else []
        return render_template('agenda.html',items=items,blocks=blocks,durations=DURATIONS,staff=staff,who=who)

    @app.route('/direitos',methods=['GET','POST'])
    def rights():
        """Canal público do titular: protocolo de alta entropia mostrado uma vez; só o resumo é guardado.
        Nenhum dado pessoal ou resposta é devolvido nesta página."""
        if request.method=='POST':
            limit=security.Limiter(db(),now())
            key='rights:'+digest(client_ip())
            if limit.blocked(key,5,3600):
                abort(429)
            kind=required('kind',80)
            if kind not in RIGHTS:
                abort(400,'Escolha o tipo de solicitação.')
            contact=request.form.get('contact','').strip().lower()[:160]
            if contact and not imports.EMAIL.match(contact):
                abort(400,'E-mail de contato inválido.')
            detail=request.form.get('detail','').strip()[:1000] or None
            limit.fail(key)
            code='DT-'+secrets.token_urlsafe(24)
            rid=db().execute('INSERT INTO rights_request(hash,kind,contact,detail,account,created,updated) VALUES(?,?,?,?,?,?,?) RETURNING id',
                             (digest(code),kind,contact or None,detail,g.user['id'] if g.user else None,now(),now())).fetchone()[0]
            notify.enqueue(db(),'direitos',f'direitos:{rid}',app.config['NOTIFY_TO'],'RAFAHMED: nova solicitação de titular',
                           'Nova solicitação de direitos do titular para análise. Acesse com sua conta: '+link('rights_admin'))
            audit('Solicitação de titular',None,None,actor=g.user['id'] if g.user else 0)
            db().commit()
            return render_template('rights.html',stage='code',code=code)
        return render_template('rights.html',stage='form',kinds=RIGHTS)

    @app.post('/direitos/consulta')
    def rights_status():
        limit=security.Limiter(db(),now())
        key='rightsq:'+digest(client_ip())
        if limit.blocked(key,20,3600):
            abort(429)
        limit.fail(key)
        r=one('SELECT state,created,updated FROM rights_request WHERE hash=?',digest(request.form.get('code','').strip()[:80]))
        db().commit()
        return render_template('rights.html',stage='status',found=r)

    @app.route('/direitos/painel',methods=['GET','POST'])
    def rights_admin():
        if g.user['role']!='admin':
            abort(403)
        if request.method=='POST':
            state=required('state',20)
            if state not in RIGHTS_STATES:
                abort(400)
            if not db().execute('UPDATE rights_request SET state=?,updated=? WHERE id=?',(state,now(),request.form.get('id',type=int))).rowcount:
                abort(404)
            audit('Solicitação de titular: '+state,None,None)
            db().commit()
            flash('Situação atualizada.')
            return redirect(url_for('rights_admin'))
        items=db().execute('SELECT id,kind,contact,detail,account,state,created,updated FROM rights_request ORDER BY id DESC LIMIT 200').fetchall()
        return render_template('rights.html',stage='admin',items=items,states=RIGHTS_STATES)

    def panel_data(o,month):
        """Indicadores agregados da instituição. Nunca separa consultas individuais por unidade ou serviço."""
        units=db().execute("""SELECT u.kind,u.name,(SELECT count(*) FROM account a WHERE a.unit=u.id AND a.active=1 AND a.role='member') n
                              FROM unit u WHERE u.org=? AND u.active=1 ORDER BY u.kind,u.name""",(o['id'],)).fetchall()
        counts={f"{u['kind']}: {u['name']}":u['n'] for u in units}
        counts['Sem unidade informada']=one("SELECT count(*) FROM account WHERE org=? AND role='member' AND active=1 AND unit IS NULL",o['id'])[0]
        total=sum(counts.values())
        start=f'{month}-01'
        y,mo=map(int,month.split('-'))
        end=f'{y+mo//12}-{mo%12+1:02d}-01'
        inst=dict(db().execute("""SELECT state,count(*) FROM ticket WHERE org=? AND kind='institution' AND created>=? AND created<?
                                  GROUP BY state""",(o['id'],start,end)).fetchall())
        personal=one("""SELECT count(*) FROM ticket WHERE org=? AND kind='individual' AND state<>'Cancelado' AND created>=? AND created<?""",
                      o['id'],start,end)[0]
        return dict(participants=suppress(counts),total=total if total>=MIN_GROUP or total==0 else None,
                    institutional={s:inst.get(s,0) for s in STATES},personal=personal if personal>=MIN_GROUP or personal==0 else None,
                    month=month,minimum=MIN_GROUP)

    def panel_scope():
        if g.user['role']=='manager':
            return scoped_org(g.user['org'])
        if g.user['role']=='admin':
            return scoped_org(request.args.get('org',type=int))
        abort(403)

    def panel_month():
        month=request.args.get('mes') or datetime.now(ZONE).strftime('%Y-%m')
        try:
            datetime.strptime(month,'%Y-%m')
        except ValueError:
            abort(400,'Mês inválido.')
        return month

    @app.get('/painel')
    def panel():
        o=panel_scope()
        return render_template('panel.html',org=o,d=panel_data(o,panel_month()))

    @app.get('/painel.csv')
    def panel_csv():
        import csv,io
        o=panel_scope()
        d=panel_data(o,panel_month())
        buf=io.StringIO()
        w=csv.writer(buf,delimiter=';')
        w.writerow(['Instituição',safe_cell(o['name']),'Mês',d['month']])
        w.writerow(['Indicador','Categoria','Valor'])
        for k,v in d['participants'].items():
            w.writerow(['Participantes ativos',safe_cell(k),v if v is not None else f'menos de {MIN_GROUP}'])
        w.writerow(['Participantes ativos','Total',d['total'] if d['total'] is not None else f'menos de {MIN_GROUP}'])
        for k,v in d['institutional'].items():
            w.writerow(['Pedidos institucionais',k,v])
        w.writerow(['Atendimentos individuais no mês','Total',d['personal'] if d['personal'] is not None else f'menos de {MIN_GROUP}'])
        w.writerow(['Critério',f'Grupos com menos de {MIN_GROUP} pessoas não são exibidos; supressão complementar aplicada.',''])
        audit('Exportação agregada',o['id'],None)
        db().commit()
        return app.response_class('\ufeff'+buf.getvalue(),mimetype='text/csv',
                                  headers={'Content-Disposition':'attachment; filename="indicadores.csv"'})

    @app.post('/<action>')
    def change(action):
        u=g.user
        role=u['role']
        if action=='instituicao' and role=='admin':
            kind=required('kind')
            if kind not in ('Empresa','Igreja'):
                abort(400)
            row=db().execute('INSERT INTO org(name,kind) VALUES(?,?) ON CONFLICT DO NOTHING RETURNING id',(required('name'),kind)).fetchone()
            if not row:
                abort(409)
            if kind=='Igreja':
                for name in CHURCH_PROGRAMS:
                    db().execute("INSERT INTO unit(org,kind,name) VALUES(?,'Programa',?)",(row[0],name))
            audit('Instituição cadastrada',row[0],None)
        elif action=='convidar' and role in ('manager','admin'):
            target='member' if role=='manager' else required('role')
            if target not in ('manager','member','staff'):
                abort(403)
            org=u['org'] if role=='manager' else request.form.get('org',type=int)
            title=None
            if target=='staff':
                org=None
                title=required('title')
                if title not in STAFF_TITLES or request.form.get('confirmado')!='1':
                    abort(400,'Profissionais só podem ser convidados após a equipe confirmar identidade, função e registro profissional.')
            elif not one('SELECT id FROM org WHERE id=?',org):
                abort(400)
            unit=valid_unit(org,request.form.get('unit',type=int)) if org else None
            email=required('email',160).lower()
            if not imports.EMAIL.match(email) or one('SELECT id FROM account WHERE email=?',email):
                abort(400,'E-mail inválido ou já cadastrado.')
            code=create_invite(app,email,org,target,unit,title)
            audit('Convite gerado',org,None)
            db().commit()
            return render_template('portal.html',mode='code',code=code,activate=link('activate'))
        elif action=='cancelar-convite' and role in ('manager','admin'):
            t=one('SELECT * FROM invite WHERE hash=?',required('invite',80))
            if not t or (role=='manager' and (t['org']!=u['org'] or t['role']!='member')):
                abort(403)
            db().execute('DELETE FROM invite WHERE hash=?',(t['hash'],))
            audit('Convite cancelado',t['org'],None)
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
        elif action=='reenviar' and role=='admin':
            if not db().execute("UPDATE message SET state='erro',attempts=0,next_at=0 WHERE id=? AND state='falhou'",(required('id'),)).rowcount:
                abort(409)
            audit('Notificação reenfileirada',None,None)
        elif action=='pedido' and role in ('member','manager'):
            service=required('service')
            if service not in (GROUP if role=='manager' else PERSONAL):
                abort(400)
            check_contract(u['org'],service)
            if one("SELECT 1 FROM ticket WHERE owner=? AND service=? AND state='Recebido' AND created_at>?",u['id'],service,now()-120):
                flash('Este pedido já foi registrado há instantes. Acompanhe abaixo.')
                return redirect(url_for('home'))
            tid=db().execute('INSERT INTO ticket(owner,org,kind,service,created_at) VALUES(?,?,?,?,?) RETURNING id',
                (u['id'],u['org'],'institution' if role=='manager' else 'individual',service,now())).fetchone()[0]
            db().execute('INSERT INTO outbox(ticket) VALUES(?)',(tid,))
            ticket_event(tid,'Recebido')
            notify.enqueue(db(),'pedido',f'pedido:{tid}',app.config['NOTIFY_TO'],f'RAFAHMED: novo pedido {protocol(tid)}',
                           f'Novo pedido {protocol(tid)} recebido no portal. Acesse com sua conta: {link("ticket_page",tid=tid)}')
            db().commit()
            flash(f'Pedido {protocol(tid)} registrado. A RAFAHMED vai analisar e confirmar o horário.')
            return redirect(url_for('home'))
        elif action=='agendar' and role=='admin':
            schedule(app,required('id'),request.form.getlist('staff'),parse_slot(request.form.get('slot')),
                     request.form.get('duration',60,type=int))
        else:
            abort(403)
        db().commit()
        flash('Alteração registrada.')
        return redirect(url_for('home'))

    @app.errorhandler(400)
    @app.errorhandler(403)
    @app.errorhandler(409)
    @app.errorhandler(413)
    @app.errorhandler(404)
    @app.errorhandler(429)
    def invalid(error):
        detail=error.description if error.description!=type(error).description else None
        return render_template('portal.html',mode='error',status=error.code,detail=detail),error.code
    return app
