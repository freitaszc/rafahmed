"""Transactional portal alerts. No clinical information in outbound messages."""
import http.client, json, hashlib
import os, re, smtplib, ssl, time, logging
from email.message import EmailMessage
from email.utils import parseaddr
from datetime import datetime, timedelta
from zoneinfo import ZoneInfo

DDL="""CREATE TABLE IF NOT EXISTS alerts(
 event_key TEXT PRIMARY KEY, audience INTEGER REFERENCES account(id), category TEXT NOT NULL,
 ticket INTEGER REFERENCES ticket(id), due BIGINT NOT NULL, expires BIGINT NOT NULL,
 tries INTEGER NOT NULL DEFAULT 0, status TEXT NOT NULL DEFAULT 'pending', detail TEXT,visible_at BIGINT,seen INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS alerts_due ON alerts(status,due);"""
OFFICE='rafahmedbr@gmail.com'
TEXT={
 'probe':'Teste técnico de entrega do portal RAFAHMED. Nenhuma ação necessária.',
 'receipt':'Seu pedido foi registrado. Acompanhe o andamento no portal.',
 'referral':'Há um convite privado disponível na página inicial do seu portal.',
 'schedule':'Sua agenda foi atualizada. Confira os horários no portal.',
 'removed':'Uma atividade saiu da sua agenda. Confira a atualização no portal.',
 'cancel':'Um agendamento ou pedido foi cancelado. Consulte o portal.',
 'reminder':'Você tem um compromisso nas próximas 24 horas. Confira a agenda no portal.',
 'complete':'Um pedido foi concluído. Consulte o portal.',
 'renew':'Há um contrato próximo da renovação. Consulte a área de contratos.'
}
def api_ready():
    return bool(os.getenv('RAFAH_RESEND_KEY') and os.getenv('RAFAH_MAIL_FROM'))

def ready():
    if os.getenv('RENDER') and os.getenv('RAFAH_ENABLE_SMTP')!='1':
        return False
    return all(os.getenv(k,'').strip() for k in ('SMTP_SERVER','SMTP_USERNAME','SMTP_PASSWORD'))

def smtp(to,subject,message):
    if not ready():
        return 'config'
    if not re.fullmatch(r"[^\s,;<>@:\[\]\\\x00-\x1f]+@[^\s,;<>@:\[\]\\\x00-\x1f]+\.[a-zA-Z]{2,}",to):
        return 'address'
    try:
        user=os.environ['SMTP_USERNAME'].strip()
        sender=parseaddr(os.getenv('EMAIL_FROM') or user)[1]
        msg=EmailMessage()
        msg['From']=sender
        msg['To']=to
        msg['Subject']=subject
        msg.set_content(message)
        context=ssl.create_default_context()
        host=os.environ['SMTP_SERVER'].strip()
        port=int(os.getenv('SMTP_PORT') or '587')
        client=smtplib.SMTP_SSL(host,port,timeout=6,context=context) if port==465 else smtplib.SMTP(host,port,timeout=6)
        try:
            if port!=465:
                client.ehlo()
                client.starttls(context=context)
                client.ehlo()
            client.login(user,os.environ['SMTP_PASSWORD'])
            if client.send_message(msg,from_addr=sender,to_addrs=[to]):
                return 'recipient'
            return 'accepted'
        finally:
            client.close()
    except smtplib.SMTPAuthenticationError:
        return 'auth'
    except ssl.SSLError:
        return 'tls'
    except smtplib.SMTPException:
        return 'provider'
    except (ValueError,OSError,KeyError):
        return 'connection'

def send(to,title,body,key):
    if not api_ready():
        return smtp(to,title,body)
    if not re.fullmatch(r"[^\s,;<>@:\[\]\\\x00-\x1f]+@[^\s,;<>@:\[\]\\\x00-\x1f]+\.[a-zA-Z]{2,}",to):
        return 'address'
    client=http.client.HTTPSConnection('api.resend.com',timeout=6)
    try:
        data=json.dumps(dict(to=[to],subject=title,text=body,**{'from':os.environ['RAFAH_MAIL_FROM']}))
        client.request('POST','/emails',data,{'Authorization':'Bearer '+os.environ['RAFAH_RESEND_KEY'],
            'Content-Type':'application/json','Idempotency-Key':'rm-'+hashlib.sha256(key.encode()).hexdigest()})
        response=client.getresponse()
        if 200<=response.status<300 and json.loads(response.read(8192)).get('id'):
            return 'accepted'
        return 'provider'
    except (OSError,ValueError,KeyError,AttributeError,http.client.HTTPException):
        return 'connection'
    finally:
        client.close()

def add(conn,key,category,uid=None,ticket=None,due=None,expires=None):
    ts=int(time.time())
    conn.execute("""INSERT INTO alerts(event_key,category,audience,ticket,due,expires,visible_at)
        VALUES(?,?,?,?,?,?,?) ON CONFLICT(event_key) DO NOTHING""",
        (key,category,uid,ticket,due or ts,expires or ts+86400,due or ts))

def changed(conn,tid,action,former=()):
    t=conn.execute('SELECT owner,slot FROM ticket WHERE id=?',(tid,)).fetchone()
    current={r['staff'] for r in conn.execute('SELECT staff FROM booking WHERE ticket=?',(tid,)).fetchall()}
    key=str(tid)+'-'+os.urandom(10).hex()
    conn.execute("UPDATE alerts SET status='obsolete' WHERE ticket=? AND category IN ('schedule','reminder','removed','office')",(tid,))
    if action=='concluir':
        add(conn,key,'complete',t['owner'],tid)
        return
    for uid in current|{t['owner']}:
        if action=='cancelar':
            add(conn,key+':'+str(uid),'cancel',uid,tid)
        else:
            when=int(datetime.strptime(t['slot'],'%Y-%m-%d %H:%M').replace(tzinfo=ZoneInfo('America/Sao_Paulo')).timestamp())
            add(conn,key+':'+str(uid),'schedule',uid,tid,expires=when)
            if when-int(time.time())>86400:
                add(conn,key+':rem:'+str(uid),'reminder',uid,tid,when-86400,when)
    for uid in set(former)-current:
        add(conn,key+':old:'+str(uid),'removed',uid,tid)

def deliver(conn,row,office):
    category=row['category']
    if category=='office':
        t=conn.execute("SELECT t.state,o.sent FROM ticket t JOIN outbox o ON t.id=o.ticket WHERE t.id=?",(row['ticket'],)).fetchone()
        if not t or t['sent'] or t['state']!='Recebido':
            return 'obsolete'
        return 'accepted' if office(row['ticket']) else 'provider'
    if category not in TEXT:
        return 'obsolete'
    if category in ('probe','renew'):
        to=OFFICE
    else:
        user=conn.execute('SELECT email FROM account WHERE id=? AND active=1',(row['audience'],)).fetchone()
        if not user:
            return 'obsolete'
        if category=='referral' and not conn.execute('SELECT 1 FROM referral WHERE member=? AND ref=?',(row['audience'],row['event_key'].split(':')[-1])).fetchone():
            return 'obsolete'
        to=user['email']
    title='RAFAHMED | Teste técnico do portal' if category=='probe' else 'RAFAHMED | Atualização no portal'
    conn.commit()
    return send(to,title,TEXT[category]+'\n\nhttps://www.rafahmed.com.br/portal/',row['event_key'])

def drain(conn,office):
    ts=int(time.time())
    conn.execute("UPDATE alerts SET status='expired' WHERE status='pending' AND expires<=?",(ts,))
    conn.execute("DELETE FROM alerts WHERE expires<?",(ts-30*86400,))
    conn.commit()
    for _ in range(12):
        ts=int(time.time())
        row=conn.execute("""UPDATE alerts SET due=?,tries=tries+1 WHERE event_key=(
            SELECT event_key FROM alerts WHERE status='pending' AND due<=? AND expires>?
            ORDER BY due,event_key LIMIT 1) AND status='pending' AND due<=? RETURNING *""",
            (ts+180,ts,ts,ts)).fetchone()
        conn.commit()
        if not row:
            break
        result=deliver(conn,row,office)
        status=result if result in ('accepted','obsolete') else ('failed' if row['tries']>=4 or result in ('auth','address','config') else 'pending')
        conn.execute("UPDATE alerts SET detail=?,status=?,due=? WHERE event_key=? AND status='pending'",
                     (result,status,ts+60*5**min(3,row['tries']-1),row['event_key']))
        if result=='accepted' and row['category']=='office':
            conn.execute('UPDATE outbox SET sent=? WHERE ticket=?',(datetime.now(ZoneInfo('UTC')).isoformat(),row['ticket']))
        conn.commit()

def run(connect,office):
    last_day=None
    while True:
        try:
            conn=connect()
            try:
                today=datetime.now(ZoneInfo('America/Sao_Paulo')).date()
                if last_day!=today:
                    for row in conn.execute('SELECT id,contract_end FROM org WHERE contract_start<=? AND contract_end>? AND contract_end<=?',
                                            (today.isoformat(),today.isoformat(),(today+timedelta(days=30)).isoformat())).fetchall():
                        add(conn,f"renew:{row['id']}:{row['contract_end']}",'renew')
                    conn.commit()
                    last_day=today
                if api_ready() or ready():
                    drain(conn,office)
                else:
                    conn.execute("DELETE FROM alerts WHERE expires<?",(int(time.time())-30*86400,))
                    conn.commit()
            finally:
                conn.close()
        except Exception as exc:
            logging.warning('Portal alert processing unavailable: %s',type(exc).__name__)
        time.sleep(45)
