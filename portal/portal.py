"""Portal institucional isolado. Não utiliza o banco clínico."""
import os
import json
import http.client
import re
from urllib.parse import quote
import secrets
import sqlite3
from datetime import date, datetime, timedelta, timezone
from hashlib import sha256
from zoneinfo import ZoneInfo
import click
from flask import Flask, request, g, session, abort, redirect, render_template, flash, url_for
from werkzeug.security import generate_password_hash, check_password_hash

if __package__:
    from . import directory, ambiente, alerts
else:
    import directory, ambiente, alerts

PROGRAMS=('Comunhão','Servir','PastoreAR')
def email_ready():
    return alerts.ready() or bool(os.getenv('RAFAH_RESEND_KEY') and os.getenv('RAFAH_MAIL_FROM'))

def notify_office(ticket):
    # Only ticket identifiers go to the administrative inbox, never contact or health data.
    if not (os.getenv('RAFAH_RESEND_KEY') and os.getenv('RAFAH_MAIL_FROM')):
        return alerts.smtp(alerts.OFFICE,f'RAFAHMED | Solicitação RM{ticket}',
            f'Novo pedido RM{ticket}. Consulte https://www.rafahmed.com.br/portal/#agenda')=='accepted'
    if not email_ready():
        return False
    conn=http.client.HTTPSConnection('api.resend.com',timeout=4)
    try:
        body=json.dumps({'from':os.environ['RAFAH_MAIL_FROM'],'to':['rafahmedbr@gmail.com'],
             'subject':f'RAFAHMED | Solicitação RM{ticket}',
             'text':f'Novo pedido RM{ticket}. Consulte o painel em https://www.rafahmed.com.br/portal/#agenda'})
        conn.request('POST','/emails',body,{'Authorization':'Bearer '+os.environ['RAFAH_RESEND_KEY'],
            'Content-Type':'application/json','User-Agent':'RafahMed/1.0',
            'Idempotency-Key':f'rafahmed-pedido-{ticket}'})
        response=conn.getresponse()
        return 200<=response.status<300 and bool(json.loads(response.read(8192)).get('id'))
    except (OSError,ValueError,KeyError,AttributeError,http.client.HTTPException):
        return False
    finally:
        conn.close()

PERSONAL = ('Clínica geral','Psicologia','Psiquiatria','Orientação')
ACTIVITIES = ('DDS','Palestra','Treinamento')
CONSULTATIONS = tuple('Consulta · '+s for s in PERSONAL)
GROUP = ('Campanha','DDS','Treinamento','Palestra','Relatório institucional','Apoio à NR-1','Reunião de devolutiva') + CONSULTATIONS
ROLES = {'admin':'Administração', 'manager':'Gestão institucional', 'staff':'Profissional', 'member':'Participante'}
AGENDA = """CREATE TABLE IF NOT EXISTS booking(
 ticket INTEGER NOT NULL REFERENCES ticket,
 staff INTEGER NOT NULL REFERENCES account,
 minutes INTEGER NOT NULL CHECK(minutes BETWEEN 5 AND 480),
 PRIMARY KEY(ticket,staff))"""
REFER_SERVICE = 'Solicitar atendimento para um colaborador'
SCHEMA = """
CREATE TABLE IF NOT EXISTS attempts(keyhash TEXT PRIMARY KEY,tries INTEGER NOT NULL,started BIGINT NOT NULL);
CREATE TABLE IF NOT EXISTS org(id INTEGER PRIMARY KEY,name TEXT NOT NULL UNIQUE COLLATE NOCASE,kind TEXT NOT NULL,contract_start DATE,contract_end DATE,contract_terms TEXT NOT NULL DEFAULT '{}',contract_revision INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS account(id INTEGER PRIMARY KEY,name TEXT NOT NULL,email TEXT UNIQUE NOT NULL,
 password TEXT NOT NULL,role TEXT NOT NULL,org INTEGER REFERENCES org,active INTEGER DEFAULT 1,version INTEGER DEFAULT 1,
 CHECK((role IN ('member','manager') AND org IS NOT NULL) OR (role IN ('admin','staff') AND org IS NULL)));
CREATE TABLE IF NOT EXISTS referral(member INTEGER PRIMARY KEY REFERENCES account(id),org INTEGER NOT NULL REFERENCES org(id),sender INTEGER NOT NULL REFERENCES account(id),ref TEXT UNIQUE NOT NULL,created BIGINT NOT NULL);
CREATE TABLE IF NOT EXISTS team_contact(id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE, phone TEXT UNIQUE, staff INTEGER UNIQUE REFERENCES account(id),email TEXT UNIQUE);
CREATE TABLE IF NOT EXISTS org_program(org INTEGER PRIMARY KEY REFERENCES org(id),program TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS invite(hash TEXT PRIMARY KEY,email TEXT,org INTEGER REFERENCES org,role TEXT,
 creator INTEGER REFERENCES account,version INTEGER,expires INTEGER);
CREATE TABLE IF NOT EXISTS ticket(id INTEGER PRIMARY KEY,owner INTEGER REFERENCES account,org INTEGER REFERENCES org,
 kind TEXT,service TEXT,topic TEXT,audience INTEGER,requested_minutes INTEGER,requested_time TEXT,state TEXT DEFAULT 'Recebido',staff INTEGER REFERENCES account,slot TEXT,created TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE UNIQUE INDEX IF NOT EXISTS staff_time ON ticket(staff,slot) WHERE state='Agendado';
CREATE UNIQUE INDEX IF NOT EXISTS person_time ON ticket(owner,slot) WHERE state='Agendado' AND kind='individual';
CREATE TABLE IF NOT EXISTS history(id INTEGER PRIMARY KEY,actor INTEGER,event TEXT,org INTEGER,target INTEGER,created TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS preference(ticket INTEGER PRIMARY KEY REFERENCES ticket(id),day TEXT NOT NULL,period TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS site_contact(ticket INTEGER PRIMARY KEY REFERENCES ticket(id),fingerprint TEXT UNIQUE NOT NULL,payload TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS outbox(ticket INTEGER PRIMARY KEY REFERENCES ticket,sent TEXT);
"""

SCHEMA+=alerts.DDL

def db():
    return g.conn

def one(sql,*args):
    return db().execute(sql,args).fetchone()

def now():
    return int(datetime.now(timezone.utc).timestamp())

def digest(s):
    return sha256(s.encode()).hexdigest()

def required(k,n=100):
    v=request.form.get(k,'').strip()
    if not v or len(v)>n:
        abort(400)
    return v

def audit(event,org,target):
    db().execute('INSERT INTO history(actor,event,org,target) VALUES(?,?,?,?)',
                 (g.user['id'],event,org,target))

LIMITS={'dds':'DDS','training':'Treinamento','talk':'Palestra','campaign':'Campanha','consult':'Consultas institucionais'}

def contract_cards(orgs,tickets,today):
    cards={}
    for org in orgs:
        start,end=org['contract_start'],org['contract_end']
        status='Sem vigência'
        remaining=None
        if start and end:
            start,end=date.fromisoformat(str(start)),date.fromisoformat(str(end))
            remaining=(end-today).days
            status=('Futuro' if start>today else 'Encerrado' if remaining<=0 else
                    'Renovar em breve' if remaining<=30 else 'Vigente')
        cards[org['id']]=dict(org=org,start=start,end=end,status=status,remaining=remaining,
            limits=json.loads(org['contract_terms']),used={k:0 for k in LIMITS})
    for t in tickets:
        if t['kind']!='institution' or t['state']!='Concluído' or not t['slot']:
            continue
        card=cards.get(t['org'])
        if not card or not card['start'] or not str(card['start'])<=t['slot'][:10]<str(card['end']):
            continue
        for k,label in LIMITS.items():
            if t['service']==label or (k=='consult' and t['service'] in CONSULTATIONS):
                card['used'][k]+=1
    return sorted(cards.values(),key=lambda c:(c['status']!='Renovar em breve',c['end'] or date.max,c['org']['name']))

def create_app(config=None):
    app=Flask(__name__)
    app.config.update(SECRET_KEY=os.environ.get('PORTAL_SECRET'),DATABASE=os.getenv('PORTAL_DATABASE_URL') or os.path.join(app.instance_path,'portal.sqlite'),
                      SESSION_COOKIE_NAME='rafah_portal',SESSION_COOKIE_SECURE=True,SESSION_COOKIE_HTTPONLY=True,
                      SESSION_COOKIE_SAMESITE='Lax',PERMANENT_SESSION_LIFETIME=timedelta(minutes=30),MAX_CONTENT_LENGTH=32768)
    app.config.update(config or {})
    if not app.secret_key or len(app.secret_key)<32:
        raise RuntimeError('Configure PORTAL_SECRET independente com pelo menos 32 caracteres.')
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
        c=sqlite3.connect(app.config['DATABASE'])
        c.row_factory=sqlite3.Row
        c.execute('PRAGMA foreign_keys=ON')
        return c

    directory.register(app,connect)
    ambiente.register(app)

    @app.cli.command('init-portal')
    @click.argument('email')
    @click.password_option()
    def init(email,password):
        if len(password)<12:
            raise click.ClickException('Use 12 caracteres ou mais.')
        with connect() as c:
            c.executescript(SCHEMA+';'+AGENDA+';'+directory.DDL+';'+ambiente.DDL)
            c.execute('BEGIN IMMEDIATE')
            if c.execute("SELECT 1 FROM account WHERE role='admin'").fetchone():
                raise click.ClickException('Administrador já cadastrado.')
            c.execute("INSERT INTO account(name,email,password,role) VALUES('Paulo',?,?,'admin')",
                      (email.lower(),generate_password_hash(password)))

    @app.cli.command('upgrade-agenda')
    def upgrade_agenda():
        with connect() as c:
            c.execute(AGENDA)

    @app.cli.command('upgrade-directory')
    def upgrade_directory():
        with connect() as c:
            c.execute(directory.DDL)

    def throttle():
        key=digest(request.endpoint+'|'+required('email',160).lower())
        current=now()
        db().execute('DELETE FROM attempts WHERE started<?',(current-900,))
        row=one('SELECT tries FROM attempts WHERE keyhash=?',key)
        if row and row['tries']>=8:
            abort(429)
        db().execute("""INSERT INTO attempts(keyhash,tries,started) VALUES(?,1,?)
                     ON CONFLICT(keyhash) DO UPDATE SET tries=attempts.tries+1""",(key,current))
        return key

    @app.errorhandler(429)
    def slow_down(error):
        return 'Muitas tentativas. Aguarde 15 minutos.',429,{'Retry-After':'900'}

    # Independent synthetic workspace. Recheck the real administrator on every request.
    from pathlib import Path
    practice_root=Path(app.instance_path)/'practice'
    def practice_path():
        return practice_root/(digest(str(session['uid'])+':'+session['practice'])+'.db')

    def end_practice():
        if session.get('practice'):
            practice_path().unlink(missing_ok=True)
        session.pop('practice',None)
        session.pop('persona',None)
        session.pop('_flashes',None)
        session['csrf']=secrets.token_hex(24)

    def start_practice():
        practice_root.mkdir(mode=0o700,parents=True,exist_ok=True)
        for old in practice_root.glob('*.db'):
            try:
                if old.stat().st_mtime < now()-1800:
                    old.unlink(missing_ok=True)
            except FileNotFoundError:
                pass
        session['practice']=secrets.token_hex(32)
        trial=sqlite3.connect(practice_path())
        try:
            trial.executescript(SCHEMA+';'+AGENDA+';'+directory.DDL+';'+ambiente.DDL)
            trial.execute("INSERT INTO org(name,kind) VALUES('Empresa de demonstração','Empresa')")
            for role,label in ROLES.items():
                trial.execute("INSERT INTO account(name,email,password,role,org) VALUES(?,?,?,?,?)",
                    (label+' de teste',role+'@example.invalid','!',role,1 if role in ('manager','member') else None))
            trial.commit()
        finally:
            trial.close()

    @app.post('/simular')
    def simulate():
        if not g.user or g.user['role']!='admin':
            abort(403)
        target=required('perfil')
        if target=='encerrar':
            end_practice()
        elif target in ROLES:
            if not session.get('practice') or not practice_path().exists():
                start_practice()
            session['persona']=target
            session['csrf']=secrets.token_hex(24)
        else:
            abort(400)
        return redirect(url_for('home'))

    import threading
    worker_lock=threading.Lock()
    worker=None
    @app.before_request
    def prepare():
        nonlocal worker
        if pg and app.config.get('PORTAL_LIVE') and not app.testing:
            with worker_lock:
                if worker is None or not worker.is_alive():
                    worker=threading.Thread(target=alerts.run,args=(connect,notify_office),daemon=True)
                    worker.start()
        if request.endpoint=='static':
            return None
        if pg:
            try:
                g.conn=connect()
            except psycopg2.OperationalError:
                return 'Portal temporariamente indisponível. Tente novamente em breve.',503,{'Retry-After':'60'}
        else:
            g.conn=connect()
        if request.method=='POST':
            if not session.get('csrf') or not secrets.compare_digest(session['csrf'].encode(),request.form.get('csrf','').encode()):
                abort(403)
            if request.endpoint!='mailbox':
                db().execute('BEGIN IMMEDIATE')
        session.setdefault('csrf',secrets.token_hex(24))
        if request.endpoint=='site_contact':
            return
        g.user=one('SELECT id,name,role,org,version FROM account WHERE id=? AND active=1 AND version=?',
                   session.get('uid'),session.get('version'))
        if request.endpoint not in ('login','activate','static','recover') and not g.user:
            if request.method=='GET' and request.path=='/email/atendimento/':
                return redirect(url_for('login',destino='atendimento'))
            return redirect(url_for('login'))

        if g.user and (not session.get('sid') or one('SELECT 1 FROM attempts WHERE keyhash=?','logout:'+digest(session['sid']))):
            session.clear()
            return redirect(url_for('login'))
        if session.get('practice'):
            if not g.user or g.user['role']!='admin':
                session.clear()
                abort(403)
            if request.endpoint=='simulate':
                return
            if request.endpoint=='logout':
                end_practice()
                return
            if request.endpoint not in ('home','change','indicators','ambiente'):
                return redirect(url_for('home'))
            path=practice_path()
            if not path.exists() or path.stat().st_mtime < now()-1800:
                end_practice()
                flash('Simulação encerrada. Você voltou ao painel real.')
                return redirect(url_for('home'))
            g.conn.close()
            g.conn=sqlite3.connect(path.as_uri()+'?mode=rw',uri=True)
            g.conn.row_factory=sqlite3.Row
            g.conn.execute('PRAGMA foreign_keys=ON')
            if request.method=='POST':
                g.conn.execute('BEGIN IMMEDIATE')
            g.user=one('SELECT id,name,role,org,version FROM account WHERE role=? AND active=1',session['persona'])
            if not g.user:
                session['persona']='admin'
                return redirect(url_for('home'))
            os.utime(path,None)

    def contact_cipher():
        from cryptography.fernet import Fernet
        from base64 import urlsafe_b64encode
        return Fernet(urlsafe_b64encode(sha256(('site:'+app.secret_key).encode()).digest()))

    @app.route('/contato',methods=['GET','POST'])
    def site_contact():
        if request.method=='GET':
            return dict(csrf=session['csrf'])
        if request.form.get('website') or request.form.get('consent')!='yes':
            abort(400)
        profile=required('profile',20)
        service=required('service',60)
        options={'Empresa':('Apoio à adequação à NR-1','Apoio à NR-1'),'Igreja':PROGRAMS,
                 'Participante':('Atendimento individual','Orientação sobre acesso','Informações gerais'),
                 'Profissional':('Candidatura',)}
        common=('Proposta institucional','Demonstração','Conversa com a equipe','Campanha','Relatório institucional','Reunião de devolutiva','Atendimento individual')+ACTIVITIES
        institution=profile in ('Empresa','Igreja')
        if profile not in options or service not in options[profile]+(common if institution else ()):
            abort(400)
        data=dict(profile=profile,name=required('name',90),email=required('email',160).lower(),
                  phone=required('phone',22),org=required('org',90) if institution else '',
                  note=request.form.get('note','').strip(),day=request.form.get('day',''),size=request.form.get('size',''))
        if (not re.fullmatch(r'[^\s@]+@[^\s@]+\.[^\s@]+',data['email']) or
            not re.fullmatch(r'(?:55)?[1-9]\d(?:9\d{8}|[2-5]\d{7})',re.sub(r'[()+\s-]','',data['phone'])) or
            len(data['note'])>500 or len(data['size'])>70 or len(data['name'])<2):
            abort(400)
        if data['day']:
            try:
                if date.fromisoformat(data['day'])<datetime.now(ZoneInfo('America/Sao_Paulo')).date():
                    abort(400)
            except ValueError:
                abort(400)
        raw=json.dumps(data,sort_keys=True)
        fp=digest(app.secret_key+session['csrf']+raw+service)
        old=one('SELECT ticket FROM site_contact WHERE fingerprint=?',fp)
        if old:
            return dict(protocolo=old[0])
        throttle()
        key=digest('site-ip:'+str(request.remote_addr))
        db().execute("""INSERT INTO attempts(keyhash,tries,started) VALUES(?,1,?)
            ON CONFLICT(keyhash) DO UPDATE SET tries=attempts.tries+1""",(key,now()))
        if one('SELECT tries FROM attempts WHERE keyhash=?',key)[0]>60:
            abort(429)
        tid=db().execute("INSERT INTO ticket(kind,service) VALUES('site',?) RETURNING id",(service,)).fetchone()[0]
        db().execute("INSERT INTO site_contact(ticket,fingerprint,payload) VALUES(?,?,?)",
                     (tid,fp,contact_cipher().encrypt(raw.encode()).decode()))
        db().execute("INSERT INTO history(event,target) VALUES('site-consent-v1',?)",(tid,))
        db().execute('INSERT INTO outbox(ticket) VALUES(?)',(tid,))
        alerts.add(db(),f'office:{tid}','office',ticket=tid)
        db().commit()
        return dict(protocolo=tid),201

    def site_queue():
        if g.user['role']!='admin' or session.get('practice'):
            return []
        from cryptography.fernet import InvalidToken
        cipher=contact_cipher()
        result=[]
        for r in db().execute("""SELECT t.id,t.service,c.payload,t.created FROM ticket t JOIN site_contact c ON t.id=c.ticket
                              WHERE t.kind='site' AND t.state='Recebido' ORDER BY t.id""").fetchall():
            try:
                info=json.loads(cipher.decrypt(r['payload'].encode()))
            except InvalidToken:
                info={'name':'Falha ao decifrar contato. Confira a chave do portal.'}
            result.append(dict(id=r['id'],service=r['service'],created=r['created'],**info))
        return result

    @app.after_request
    def protect(response):
        response.headers.update({'Cache-Control':'no-store','X-Content-Type-Options':'nosniff',
          'X-Frame-Options':'DENY','Permissions-Policy':'camera=(), microphone=(), geolocation=()','Referrer-Policy':'no-referrer',
          'Content-Security-Policy':"default-src 'self'; object-src 'none'; style-src 'self' 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"})
        if request.endpoint=='mailbox':
            policy=response.headers['Content-Security-Policy']
            response.headers['Content-Security-Policy']=policy.replace("form-action 'self';", "form-action 'self' https://accounts.zoho.com; img-src 'self' https://mail.zoho.com/zm/ImageSignature;")
        return response

    @app.teardown_request
    def close(exc):
        if 'conn' in g:
            g.conn.close()

    @app.route('/entrar',methods=['GET','POST'])
    def login():
        if request.method=='POST':
            key=throttle()
            u=one('SELECT * FROM account WHERE email=? AND active=1',required('email',160).lower())
            if u and check_password_hash(u['password'],required('password',256)):
                db().execute('DELETE FROM attempts WHERE keyhash=?',(key,))
                db().commit()
                session.clear()
                session.permanent=True
                session.update(uid=u['id'],version=u['version'],sid=secrets.token_hex(24))
                if request.args.get('destino')=='atendimento' and u['role']=='admin':
                    return redirect(request.script_root+'/email/atendimento/')
                return redirect(url_for('home'))
            db().commit()
            flash('Confira o e-mail e a senha ou verifique se o acesso está ativo.')
        return render_template('portal.html',mode='login')

    @app.route('/recuperar', methods=['GET','POST'])
    def recover():
        if request.method=='GET':
            return render_template('portal.html',mode='recover')
        key=throttle()
        email=required('email',160).lower()
        code=required('code').lower()
        password=required('password',256)
        if (len(password)<12 or password!=required('confirm',256)
                or code in password.lower() or email==password.lower()):
            db().commit()
            flash('Confirme as duas senhas iguais, com pelo menos 12 caracteres, sem incluir o código.')
            return redirect(url_for('recover'))
        u=one('SELECT id,version,org FROM account WHERE email=? AND active=1',email)
        if u:
            token='reset:'+digest(f"{u['id']}:{u['version']}:{code}")
            used=db().execute('DELETE FROM attempts WHERE keyhash=? AND started>? AND started<=?',
                              (token,now()-900,now())).rowcount
            if used==1:
                updated=db().execute("""UPDATE account SET password=?,version=version+1
                    WHERE id=? AND version=? AND active=1""",
                    (generate_password_hash(password),u['id'],u['version'])).rowcount
                if updated!=1:
                    abort(409)
                db().execute('DELETE FROM attempts WHERE keyhash IN (?,?)',(key,digest('login|'+email)))
                db().execute("INSERT INTO history(actor,event,org,target) VALUES(?,?,?,?)",
                             (u['id'],'Senha redefinida',u['org'],u['id']))
                db().commit()
                session.clear()
                flash('Senha atualizada. Entre novamente. Convites pendentes emitidos por você precisam ser refeitos.')
                return redirect(url_for('login'))
        db().commit()
        flash('Código inválido ou expirado. Confira também o e-mail cadastrado.')
        return redirect(url_for('recover'))

    @app.post('/sair')
    def logout():
        if session.get('sid'):
            db().execute('INSERT INTO attempts(keyhash,tries,started) VALUES(?,0,?) ON CONFLICT DO NOTHING',
                         ('logout:'+digest(session['sid']),now()+1000))
            db().commit()
        session.clear()
        return redirect(url_for('login'))

    @app.route('/ativar',methods=['GET','POST'])
    def activate():
        if request.method=='POST':
            key=throttle()
            email=required('email',160).lower()
            code=required('code')
            password=required('password',256)
            bootstrap=os.getenv('PORTAL_FIRST_ACCESS','')
            if (app.config.get('PORTAL_LIVE') and email=='rafahmedbr@gmail.com'
                    and len(bootstrap)>=32 and bootstrap!=app.secret_key
                    and secrets.compare_digest(code.encode(),bootstrap.encode())
                    and not one("SELECT id FROM account WHERE role='admin'")):
                if len(password)<12 or password==code:
                    abort(400)
                uid=db().execute("""INSERT INTO account(name,email,password,role)
                     VALUES(?,?,?,'admin') RETURNING id""",
                     (required('name'),email,generate_password_hash(password))).fetchone()[0]
                db().execute("INSERT INTO history(actor,event,target) VALUES(?,'Ativação inicial',?)",(uid,uid))
                db().execute('DELETE FROM attempts WHERE keyhash=?',(key,))
                db().commit()
                session.clear()
                flash('Administração ativada. Entre com seu e-mail.')
                return redirect(url_for('login'))
            t=one("""SELECT i.* FROM invite i JOIN account a ON a.id=i.creator
                WHERE i.hash=? AND i.expires>? AND a.active=1 AND i.version=a.version""",digest(code),now())
            if not t or len(password)<12 or t['email']!=required('email',160).lower() or one('SELECT id FROM account WHERE email=?',t['email']):
                db().commit()
                abort(400)
            db().execute('DELETE FROM attempts WHERE keyhash=?',(key,))
            uid=db().execute('INSERT INTO account(name,email,password,org,role) VALUES(?,?,?,?,?) RETURNING id',
                (required('name'),t['email'],generate_password_hash(password),t['org'],t['role'])).fetchone()[0]
            if t['role']=='staff':
                db().execute('UPDATE team_contact SET staff=? WHERE lower(email)=? AND staff IS NULL',(uid,t['email']))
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
        orgs=people=staff=events=links=pending=[]
        today=datetime.now(ZoneInfo('America/Sao_Paulo'))
        program=one('SELECT program FROM org_program WHERE org=?',u['org']) if u['org'] else None
        q=request.args.get('q','').strip()[:100]
        if role in ('admin','manager'):
            pending=db().execute("""SELECT i.email,i.role,i.org,o.name institution,i.expires FROM invite i
                JOIN account a ON a.id=i.creator LEFT JOIN org o ON o.id=i.org
                WHERE a.version=i.version AND a.active=1 AND i.expires>? AND
                (? OR (i.org=? AND i.role='member' AND i.creator=?)) ORDER BY i.expires""",
                (now(),role=='admin',u['org'],u['id'])).fetchall()
            pending=[(r['email'],r['role'],r['org'] or 0,r['institution'] or 'RAFAHMED',
                datetime.fromtimestamp(r['expires'],ZoneInfo('America/Sao_Paulo')).strftime('%d/%m/%Y às %H:%M')) for r in pending]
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
            links=db().execute('''SELECT o.id,o.name,o.kind,l.company,p.program FROM org o LEFT JOIN org_program p ON p.org=o.id
                 LEFT JOIN directory_link l ON l.org=o.id ORDER BY o.name''').fetchall()
            staff=db().execute("SELECT id,name,email FROM account WHERE role='staff' AND active=1 ORDER BY name").fetchall()
        where,args={'admin':('1=1',()),'manager':("t.org=? AND t.kind='institution'",(u['org'],)),
                    'staff':('''(t.staff=? OR EXISTS (SELECT 1 FROM booking b WHERE b.ticket=t.id AND b.staff=?))''',(u['id'],u['id'])),'member':('t.owner=?',(u['id'],))}[role]
        tickets=db().execute("""SELECT t.*,pref.day,pref.period,coalesce((SELECT max(minutes) FROM booking WHERE ticket=t.id),60) duration,a.name requester,o.name institution,s.name professional FROM ticket t LEFT JOIN preference pref ON pref.ticket=t.id
                  JOIN account a ON t.owner=a.id JOIN org o ON o.id=t.org LEFT JOIN account s ON t.staff=s.id WHERE """
                  +where+' ORDER BY t.id DESC',args).fetchall()
        team={}
        if role in ('admin','staff','manager'):
            rows=db().execute("""SELECT b.ticket,a.name FROM booking b JOIN account a ON a.id=b.staff
                JOIN ticket t ON t.id=b.ticket WHERE b.staff<>t.staff AND """+where+' ORDER BY a.name',args)
            for row in rows.fetchall():
                team.setdefault(row['ticket'],[]).append(row['name'])
        contacts=[]
        notices={}
        if role=='admin':
            contacts=db().execute("SELECT * FROM team_contact ORDER BY name").fetchall()
            assigned=db().execute("""SELECT b.ticket,c.name,c.phone,t.slot,t.service,b.minutes FROM booking b
                JOIN ticket t ON t.id=b.ticket JOIN account a ON a.id=b.staff
                JOIN team_contact c ON c.staff=a.id
                WHERE t.state='Agendado' AND a.active=1 AND a.role='staff' AND c.phone IS NOT NULL
                ORDER BY c.name""").fetchall()
            for entry in assigned:
                when=datetime.strptime(entry['slot'],'%Y-%m-%d %H:%M')
                if when<=datetime.now(ZoneInfo('America/Sao_Paulo')).replace(tzinfo=None):
                    continue
                kind='Treinamento' if entry['service']=='Treinamento' else 'Atividade'
                msg=(f"RAFAHMED | {kind} em {when:%d/%m/%Y às %H:%M} (Brasília), "
                     f"{entry['minutes']} min. Confirme sua agenda em https://www.rafahmed.com.br/portal/entrar")
                notices.setdefault(entry['ticket'],[]).append((entry['name'],entry['phone'][-4:],
                    'https://wa.me/55'+entry['phone']+'?text='+quote(msg,safe='')))
        booked={}
        if role=='admin':
            for row in db().execute("SELECT b.ticket,b.staff FROM booking b JOIN ticket t ON t.id=b.ticket WHERE t.state='Agendado'").fetchall():
                booked.setdefault(row['ticket'],[]).append(row['staff'])
        queued={r['ticket'] for r in db().execute("SELECT ticket FROM outbox WHERE sent IS NULL").fetchall()} if role=='admin' else set()
        recipients=[]
        referral=None
        if role=='manager':
            recipients=db().execute("SELECT id,name,email FROM account WHERE org=? AND role='member' AND active=1 ORDER BY name,email",(u['org'],)).fetchall()
        if role=='member':
            referral=one("SELECT ref FROM referral WHERE member=? AND org=? AND created>?",u['id'],u['org'],now()-30*86400)
        inbox=[]
        if not session.get('practice'):
            rows=db().execute('''SELECT category,ticket,visible_at,event_key FROM alerts
                WHERE ((audience=? AND category NOT IN ('office','renew','probe'))
                OR (? AND category IN ('office','renew'))) AND seen=0
                AND status!='obsolete' AND visible_at<=? AND visible_at>?
                AND (category!='reminder' OR expires>?)
                ORDER BY visible_at DESC LIMIT 25''',(u['id'],role=='admin',now(),now()-7*86400,now())).fetchall()
            for item in rows:
                cat=item['category']
                if cat=='referral' and (not referral or not item['event_key'].endswith(':'+referral['ref'])):
                    continue
                if cat=='office' and item['ticket'] not in {t['id'] for t in tickets if t['state']=='Recebido'}:
                    continue
                text='Novo pedido disponível para análise.' if cat=='office' else alerts.TEXT.get(cat)
                if text:
                    inbox.append((text,datetime.fromtimestamp(item['visible_at'],ZoneInfo('America/Sao_Paulo')).strftime('%d/%m às %H:%M'),
                                  'contratos' if cat=='renew' else 'inicio' if cat=='referral' else 'agenda'))
        delivery={}
        if role=='admin' and not session.get('practice'):
            delivery={r['status']:r['n'] for r in db().execute('SELECT status,count(*) n FROM alerts WHERE expires>? GROUP BY status',(now()-86400*7,)).fetchall()}
        cards=contract_cards(orgs,tickets,today.date()) if role in ('admin','manager') else []
        return render_template('portal.html',site_queue=site_queue(),inbox=inbox,delivery=delivery,contracts=cards,limit_labels=LIMITS,recipients=recipients,referral=referral,refer_service=REFER_SERVICE,pending=pending,booked=booked,program=program,programs=PROGRAMS,queued=queued,
                               mail_ready=not session.get('practice') and email_ready(),local_now=today.strftime('%Y-%m-%d %H:%M'),team=team,contacts=contacts,notices=notices,mode='home' ,links=links,roles=ROLES,orgs=orgs,people=people,staff=staff,tickets=tickets,
                               events=events,activities=ACTIVITIES,consultations=PERSONAL,services=GROUP[:-len(CONSULTATIONS)]+('Solicitar consultas',REFER_SERVICE) if role=='manager' else PERSONAL,q=q)

    @app.get('/indicadores')
    def indicators():
        u=g.user
        if u['role'] not in ('admin','manager'):
            abort(403)
        admin=u['role']=='admin'
        org=request.args.get('org',type=int) if admin else u['org']
        if admin and request.args.get('org') and not org:
            abort(400)
        orgs=db().execute('SELECT id,name FROM org WHERE ? OR id=? ORDER BY name',(admin,u['org'])).fetchall()
        names={o['id']:o['name'] for o in orgs}
        if (not admin or org is not None) and org not in names:
            abort(403)
        month=request.args.get('mes','')
        if month and not re.fullmatch(r'20[0-9]{2}-(0[1-9]|1[0-2])',month):
            abort(400)
        states=('Recebido','Agendado','Concluído','Cancelado')
        counts={s:0 for s in states}
        services={s:0 for s in GROUP}
        zone=ZoneInfo('America/Sao_Paulo')
        today=datetime.now(zone)
        upcoming=[]
        rows=db().execute("""SELECT t.service,t.state,t.slot,t.created,o.name FROM ticket t
          JOIN org o ON o.id=t.org WHERE t.kind='institution' AND (? OR t.org=?)
          ORDER BY t.slot""",(admin and org is None,org)).fetchall()
        for r in rows:
            if month:
                created=datetime.fromisoformat(r['created'])
                if not created.tzinfo:
                    created=created.replace(tzinfo=timezone.utc)
                if created.astimezone(zone).strftime('%Y-%m')!=month:
                    continue
            if r['service'] not in services or r['state'] not in counts:
                continue
            counts[r['state']]+=1
            services[r['service']]+=1
            if r['state']=='Agendado' and r['slot'] and r['slot']>=today.strftime('%Y-%m-%d %H:%M'):
                upcoming.append((datetime.strptime(r['slot'],'%Y-%m-%d %H:%M').strftime('%d/%m/%Y às %H:%M'),r['service'],r['name']))
        services['Consultas institucionais']=sum(services.pop(item) for item in CONSULTATIONS)
        if request.args.get('csv')=='1':
            data='Grupo;Indicador;Quantidade\r\n'+''.join(
                f'{group};{label};{value}\r\n' for group,metrics in [('Situação',counts),('Serviço',services)]
                for label,value in metrics.items())
            return app.response_class('\ufeff'+data,mimetype='text/csv',headers={
                'Content-Disposition':f'attachment; filename=rafahmed-{org or "geral"}-{month or "historico"}.csv'})
        return render_template('indicadores.html',admin=admin,org=org,orgs=orgs,
            institution=names.get(org,'Todas as instituições'),month=month,counts=counts,
            services=services,total=sum(counts.values()),upcoming=upcoming,issued=today.strftime('%d/%m/%Y'))

    @app.post('/<action>')
    def change(action):
        u=g.user
        role=u['role']
        if action=='retornado' and role=='admin' and not session.get('practice'):
            tid=request.form.get('id',type=int)
            if not one("SELECT id FROM ticket WHERE id=? AND kind='site' AND state='Recebido'",tid):
                abort(404)
            db().execute("UPDATE ticket SET state='Concluído' WHERE id=?",(tid,))
            audit('site-retornado',None,tid)
            db().commit()
            return redirect(url_for('home',_anchor='agenda'))
        if action=='ler-avisos' and not session.get('practice'):
            db().execute('''UPDATE alerts SET seen=1 WHERE audience=? AND visible_at<=? AND seen=0''',(u['id'],now()))
            db().commit()
            return redirect(url_for('home'))
        if action=='contrato' and role=='admin':
            org=request.form.get('org',type=int)
            revision=request.form.get('revision',type=int)
            try:
                start=date.fromisoformat(required('start'))
                end=date.fromisoformat(required('end'))
            except ValueError:
                abort(400)
            if not org or not 0<org<2147483648 or revision is None or not 0<=revision<2147483647 or end<=start:
                abort(400)
            limits={}
            for key in LIMITS:
                count=request.form.get(key,'').strip()
                if count:
                    if not re.fullmatch('[0-9]{1,6}',count):
                        abort(400)
                    limits[key]=int(count)
            changed=db().execute('''UPDATE org SET contract_start=?,contract_end=?,contract_terms=?,
                contract_revision=contract_revision+1 WHERE id=? AND contract_revision=?''',
                (start.isoformat(),end.isoformat(),json.dumps(limits),org,revision))
            if not changed.rowcount:
                abort(409)
            audit(f'Contrato · {start:%d/%m/%Y} a {end:%d/%m/%Y} · revisão {revision+1}',org,u['id'])
            db().commit()
            flash('Contrato atualizado.')
            return redirect(url_for('home',_anchor='contratos'))
        if action=='instituicao' and role=='admin':
            kind=required('kind')
            if kind not in ('Empresa','Igreja'):
                abort(400)
            saved=one('INSERT INTO org(name,kind) VALUES(?,?) ON CONFLICT DO NOTHING RETURNING id',required('name'),kind)
            if not saved:
                abort(409)
            program=request.form.get('program','')
            if program:
                if kind!='Igreja' or program not in PROGRAMS:
                    abort(400)
                db().execute('INSERT INTO org_program(org,program) VALUES(?,?)',(saved['id'],program))
        elif action=='programa' and role=='admin':
            org=request.form.get('org',type=int)
            program=request.form.get('program','')
            if not one("SELECT id FROM org WHERE id=? AND kind='Igreja'",org) or program not in ('',*PROGRAMS):
                abort(400)
            if program:
                db().execute('INSERT INTO org_program(org,program) VALUES(?,?) ON CONFLICT(org) DO UPDATE SET program=excluded.program',(org,program))
            else:
                db().execute('DELETE FROM org_program WHERE org=?',(org,))
        elif action=='revogar' and role in ('admin','manager'):
            email=required('email',160).lower()
            if not db().execute("""DELETE FROM invite WHERE email=? AND role=? AND coalesce(org,0)=?
                AND (? OR (creator=? AND org=? AND role='member'))""",
                (email,required('role'),request.form.get('org',type=int),role=='admin',u['id'],u['org'])).rowcount:
                abort(403)
            audit('Convite revogado',u['org'],u['id'])
        elif action=='equipe' and role=='admin':
            name=required('name')
            phone=re.sub(r'[ ()+.-]','',request.form.get('phone',''))
            if phone.startswith('55') and len(phone)==13:
                phone=phone[2:]
            if phone and not re.fullmatch(r'[1-9][0-9]9[0-9]{8}',phone):
                flash('Confira o celular com DDD e nove dígitos.')
                return redirect(url_for('home',_anchor='equipe'))
            staff=request.form.get('staff') or None
            if staff and (not re.fullmatch('[1-9][0-9]{0,8}',staff) or not one(
                    "SELECT id FROM account WHERE id=? AND role='staff' AND active=1",int(staff))):
                abort(400)
            email=request.form.get('email','').strip().lower() or None
            if email and (len(email)>160 or not re.fullmatch(r'[^@\s]+@[^@\s]+[.][^@\s]+',email)):
                abort(400)
            if staff:
                account=one("SELECT email FROM account WHERE role='staff' AND active=1 AND id=?",int(staff))
                if email and email!=account['email']:
                    flash('Escolha a conta que corresponde ao e-mail do contato.')
                    return redirect(url_for('home',_anchor='equipe'))
                email=account['email']
            cid=request.form.get('contact')
            try:
                if cid:
                    if not re.fullmatch('[1-9][0-9]{0,8}',cid) or not db().execute(
                        'UPDATE team_contact SET name=?,phone=?,staff=?,email=? WHERE id=?',
                        (name,phone or None,staff,email,int(cid))).rowcount:
                        abort(400)
                else:
                    db().execute('INSERT INTO team_contact(name,phone,staff,email) VALUES(?,?,?,?)',
                                 (name,phone or None,staff,email))
                audit('Contato profissional atualizado',None,u['id'])
                db().commit()
                flash('Equipe atualizada.')
            except errors:
                flash('Nome, telefone, e-mail ou acesso já vinculado a outro contato.')
            return redirect(url_for('home',_anchor='equipe'))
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
            if email=='rafahmedbr@gmail.com' or '@' not in email or one('SELECT id FROM account WHERE email=?',email):
                abort(400)
            code=secrets.token_urlsafe(24)
            db().execute('DELETE FROM invite WHERE email=? AND (org=? OR (org IS NULL AND ? IS NULL)) AND role=?',(email,org,org,target))
            db().execute('INSERT INTO invite VALUES(?,?,?,?,?,?,?)',(digest(code),email,org,target,u['id'],u['version'],now()+86400))
            db().commit()
            return render_template('portal.html',mode='code',code=code,address=email,profile=ROLES[target])
        elif action=='situacao' and role in ('admin','manager'):
            a=one('SELECT * FROM account WHERE id=?',required('id'))
            if not a or a['role']=='admin' or (role=='manager' and (u['org']!=a['org'] or a['role']!='member')):
                abort(403)
            db().execute('UPDATE account SET active=1-active,version=version+1 WHERE id=?',(a['id'],))
            if a['active']:
                db().execute('DELETE FROM referral WHERE member=? OR sender=?',(a['id'],a['id']))
            audit('Desligamento' if a['active'] else 'Reativação',a['org'],a['id'])
        elif action=='pedido' and role in ('member','manager'):
            if role=='member' and request.form.get('ref'):
                if not db().execute('DELETE FROM referral WHERE ref=? AND member=? AND org=? AND created>?',
                                    (required('ref'),u['id'],u['org'],now()-30*86400)).rowcount:
                    abort(409)
                if request.form.get('decision')=='decline':
                    db().commit()
                    flash('Encaminhamento recusado. Nenhuma consulta foi solicitada.')
                    return redirect(url_for('home'))
                if request.form.get('decision')!='accept':
                    abort(400)
            service=required('service')
            if role=='manager' and service==REFER_SERVICE:
                member=request.form.get('recipient',type=int)
                if not member or not 0<member<=2147483647 or not one(
                    "SELECT id FROM account WHERE org=? AND id=? AND active=1 AND role='member'",u['org'],member):
                    abort(403)
                db().execute('DELETE FROM referral WHERE member=? AND created<=?',(member,now()-30*86400))
                ref=secrets.token_hex(16)
                inserted=db().execute('INSERT INTO referral(member,org,sender,ref,created) VALUES(?,?,?,?,?) ON CONFLICT(member) DO NOTHING',
                             (member,u['org'],u['id'],ref,now()))
                if inserted.rowcount and not session.get('practice'):
                    alerts.add(db(),'ref:'+ref,'referral',member)
                db().commit()
                flash('Encaminhamento registrado no portal do colaborador. Oriente a pessoa a consultar o portal. A entrega por e-mail depende do provedor.')
                return redirect(url_for('home'))
            if role=='manager' and service=='Solicitar consultas':
                specialty=required('specialty')
                if specialty not in PERSONAL:
                    abort(400)
                service='Consulta · '+specialty
            if service not in (GROUP if role=='manager' else PERSONAL):
                abort(400)
            topic=audience=minutes=clock=None
            day=request.form.get('day','')
            if role=='manager' and service not in ACTIVITIES:
                day=''
            if role=='manager' and service in ACTIVITIES:
                def optional_int(key,low,high):
                    value=request.form.get(key,'')
                    if not value:
                        return None
                    if not re.fullmatch('[0-9]{1,7}',value) or not low<=int(value)<=high:
                        abort(400)
                    return int(value)
                audience=optional_int('audience',1,9999999)
                minutes=optional_int('requested_minutes',5,480)
                clock=request.form.get('requested_time','')
                if clock and (not day or not re.fullmatch(r'(?:[01][0-9]|2[0-3]):[0-5][0-9]',clock)):
                    abort(400)
                topic=' '.join(request.form.get('topic','').split()) if request.form.get('mode')=='custom' else 'Tema livre'
                if not topic or len(topic)>150:
                    abort(400)
                if clock and day+'T'+clock<=datetime.now(ZoneInfo('America/Sao_Paulo')).strftime('%Y-%m-%dT%H:%M'):
                    abort(400)
            tid=db().execute('''INSERT INTO ticket(owner,org,kind,service,topic,audience,requested_minutes,requested_time)
                              VALUES(?,?,?,?,?,?,?,?) RETURNING id''',
                (u['id'],u['org'],'institution' if role=='manager' else 'individual',service,topic,audience,minutes,clock or None)).fetchone()[0]
            if day:
                try:
                    day=datetime.strptime(day,'%Y-%m-%d').date()
                except ValueError:
                    abort(400)
                period=request.form.get('period','Flexível')
                if day<datetime.now(ZoneInfo('America/Sao_Paulo')).date() or period not in ('Flexível','Manhã','Tarde','Noite'):
                    abort(400)
                db().execute('INSERT INTO preference(ticket,day,period) VALUES(?,?,?)',(tid,day.isoformat(),period))
            db().execute('INSERT INTO outbox(ticket) VALUES(?)',(tid,))
            if not session.get('practice'):
                alerts.add(db(),f'receipt:{tid}','receipt',u['id'],tid)
                alerts.add(db(),f'office:{tid}','office',ticket=tid)
        elif action=='avisar' and role=='admin':
            tid=request.form.get('id',type=int)
            if not one("SELECT ticket FROM outbox JOIN ticket ON ticket.id=outbox.ticket WHERE ticket.id=? AND sent IS NULL AND state='Recebido'",tid):
                abort(409)
        elif action in ('cancelar','concluir') and role=='admin':
            tid=required('id')
            if not tid.isascii() or not tid.isdigit() or not 0<int(tid)<=2147483647:
                abort(400)
            ticket=one('SELECT * FROM ticket WHERE id=?',int(tid))
            if not ticket or ticket['state'] not in ('Recebido','Agendado'):
                abort(409)
            if action=='concluir':
                local=datetime.now(ZoneInfo('America/Sao_Paulo')).strftime('%Y-%m-%d %H:%M')
                if ticket['state']=='Recebido' and ticket['service']=='Relatório institucional' and ticket['kind']=='institution':
                    if request.form.get('delivered')!='yes':
                        abort(400)
                elif ticket['state']!='Agendado' or ticket['slot']>local:
                    abort(409)
            state='Cancelado' if action=='cancelar' else 'Concluído'
            db().execute('UPDATE ticket SET state=? WHERE id=?',(state,int(tid)))
        elif action in ('agendar','reagendar') and role=='admin':
            try:
                ids=list(dict.fromkeys(int(v) for v in request.form.getlist('staff')))
                minutes=int(request.form.get('duration','60'))
                tid=int(required('id'))
            except ValueError:
                abort(400)
            if (not ids or len(ids)>50 or not 5<=minutes<=480 or
                    any(not 0<n<=2147483647 for n in ids+[tid])):
                abort(400)
            previous='Agendado' if action=='reagendar' else 'Recebido'
            ticket=one("SELECT * FROM ticket WHERE id=? AND state=? AND kind<>'site'",tid,previous)
            if not ticket:
                abort(409)
            if len(ids)>1 and ticket['service']!='Treinamento':
                abort(400)
            for person in ids:
                if not one("SELECT id FROM account WHERE id=? AND active=1 AND role='staff'",person):
                    abort(400)
            staff=ids[0]
            zone=ZoneInfo('America/Sao_Paulo')
            try:
                slot=datetime.strptime(required('slot'),'%Y-%m-%dT%H:%M').replace(tzinfo=zone)
            except ValueError:
                abort(400)
            if slot<=datetime.now(zone):
                abort(400)
            # All POSTs hold the same write lock until commit or rollback.
            try:
                end=slot+timedelta(minutes=minutes)
            except OverflowError:
                abort(400)
            marks=','.join('?' for _ in ids)
            conflicts=db().execute(f"""SELECT t.slot,coalesce(b.minutes,60) duration
                FROM ticket t LEFT JOIN booking b ON t.id=b.ticket
                WHERE t.state='Agendado' AND t.id<>? AND t.slot>=? AND t.slot<?
                AND (t.staff IN ({marks}) OR b.staff IN ({marks})
                  OR (t.owner=? AND t.kind='individual' AND ?='individual'))""",
                (tid,(slot-timedelta(hours=8)).strftime('%Y-%m-%d %H:%M'),end.strftime('%Y-%m-%d %H:%M'),
                 *ids,*ids,ticket['owner'],ticket['kind'])).fetchall()
            for existing in conflicts:
                start=datetime.strptime(existing['slot'],'%Y-%m-%d %H:%M').replace(tzinfo=zone)
                if start+timedelta(minutes=existing['duration'])>slot:
                    abort(409)
            try:
                changed=db().execute("""UPDATE ticket SET staff=?,slot=?,state='Agendado'
                WHERE id=? AND state=? AND owner IN (SELECT id FROM account WHERE active=1)""",
                (staff,slot.strftime('%Y-%m-%d %H:%M'),tid,previous)).rowcount
            except errors:
                changed=0
            if not changed:
                abort(409)
            former=[r['staff'] for r in db().execute('SELECT staff FROM booking WHERE ticket=?',(tid,)).fetchall()]
            db().execute('DELETE FROM booking WHERE ticket=?',(tid,))
            for person in ids:
                db().execute('INSERT INTO booking(ticket,staff,minutes) VALUES(?,?,?)',(tid,person,minutes))
        else:
            abort(403)
        if action in ('agendar','reagendar','cancelar','concluir') and not session.get('practice'):
            alerts.changed(db(),tid,action,former if action in ('agendar','reagendar') else ())
        db().commit()
        if action=='pedido' and pg and app.config.get('PORTAL_LIVE') and not app.testing:
            flash(f'Pedido RM{tid} registrado. Acompanhe pelo painel.')
        elif action in ('pedido','avisar'):
            sent=False if session.get('practice') else notify_office(tid)
            if sent:
                db().execute('UPDATE outbox SET sent=? WHERE ticket=? AND sent IS NULL',(datetime.now(timezone.utc).isoformat(),tid))
                db().commit()
            if action=='avisar':
                flash('Aviso aceito pelo serviço de e-mail.' if sent else 'O aviso permanece pendente.')
            else:
                flash(f'Pedido RM{tid} registrado. Acompanhe pelo painel.')
        else:
            flash('Alteração registrada.')
        anchor={'instituicao':'instituicoes','programa':'instituicoes','revogar':'convites','situacao':'pessoas'}.get(action,'agenda')
        return redirect(url_for('home',_anchor=anchor))

    @app.errorhandler(400)
    @app.errorhandler(403)
    @app.errorhandler(409)
    def invalid(error):
        return render_template('portal.html',mode='error',status=error.code),error.code
    if __package__:
        from . import zoho_mail
    else:
        import zoho_mail
    zoho_mail.install(app)
    return app
