"""Fila de mensagens do portal (outbox) e entrega assíncrona.

Conteúdo mínimo: protocolo e link autenticado. Nunca incluir nome do paciente, especialidade, respostas
ou documentos. Convites de acesso não passam por aqui: são entregues individualmente por quem convida.

Entrega: comando `flask portal-send` (cron ou worker), com tentativas limitadas, espera progressiva,
deduplicação pela chave única `dedup`, registro de cada tentativa em `delivery` e falhas visíveis no painel.
Backend padrão `dryrun`: não acessa a rede e marca a mensagem como `simulado`.
"""
import os
import smtplib
import ssl
import time
from email.message import EmailMessage
from email.utils import make_msgid

MAX_ATTEMPTS = 5
BACKOFF = (60, 300, 900, 3600)
STALE = 900
RESET_TTL = 1800


def enqueue(db, kind, dedup, recipient, subject, body):
    """Registra uma mensagem uma única vez por chave de deduplicação. Retorna True se criada."""
    if db.execute('SELECT 1 FROM message WHERE dedup=?', (dedup,)).fetchone():
        return False
    db.execute('''INSERT INTO message(kind,dedup,recipient,subject,body,created,next_at)
                  VALUES(?,?,?,?,?,?,0)''', (kind, dedup, recipient, subject, body, int(time.time())))
    return True


class DryRun:
    """Não envia nada. Usado por padrão, em testes e em homologação."""
    name = 'dryrun'
    simulated = True

    def __init__(self):
        self.sent = []

    def send(self, msg):
        self.sent.append(msg['dedup'])
        return 'simulado'


class Smtp:
    name = 'smtp'
    simulated = False

    def __init__(self, env=None):
        env = os.environ if env is None else env
        self.host = env.get('PORTAL_SMTP_HOST')
        self.port = int(env.get('PORTAL_SMTP_PORT', '587'))
        self.user = env.get('PORTAL_SMTP_USER')
        self.password = env.get('PORTAL_SMTP_PASSWORD')
        self.sender = env.get('PORTAL_MAIL_FROM')
        self.allow = [x.strip().lower() for x in env.get('PORTAL_MAIL_ALLOW', '').split(',') if x.strip()]
        if not (self.host and self.sender):
            raise RuntimeError('Configure PORTAL_SMTP_HOST e PORTAL_MAIL_FROM.')

    def allowed(self, recipient):
        recipient = recipient.lower()
        return not self.allow or any(recipient == a or recipient.endswith('@' + a.lstrip('@')) for a in self.allow)

    def send(self, msg):
        if not self.allowed(msg['recipient']):
            raise PermissionError('destinatário fora da lista PORTAL_MAIL_ALLOW')
        mail = EmailMessage()
        mail['From'] = self.sender
        mail['To'] = msg['recipient']
        mail['Subject'] = msg['subject']
        mail['Message-ID'] = make_msgid(idstring=msg['dedup'].replace(':', '-'), domain='rafahmed.portal')
        mail.set_content(msg['body'] or '')
        context = ssl.create_default_context()
        if self.port == 465:
            server = smtplib.SMTP_SSL(self.host, self.port, timeout=20, context=context)
        else:
            server = smtplib.SMTP(self.host, self.port, timeout=20)
            server.starttls(context=context)
        with server:
            if self.user:
                server.login(self.user, self.password or '')
            server.send_message(mail)
        return mail['Message-ID']


def backend_from(config, env=None):
    chosen = config.get('MAIL_BACKEND') or (env or os.environ).get('PORTAL_MAIL_BACKEND', 'dryrun')
    if not isinstance(chosen, str):
        return chosen
    if chosen == 'smtp':
        return Smtp(env)
    if chosen == 'dryrun':
        return DryRun()
    raise RuntimeError('PORTAL_MAIL_BACKEND aceita dryrun ou smtp.')


def deliver(connect, backend, limit=50, now=None):
    """Processa a fila uma vez. Retorna contagem por resultado."""
    now = int(now or time.time())
    stats = {'enviado': 0, 'simulado': 0, 'erro': 0, 'falhou': 0}
    with connect() as c:
        c.execute('BEGIN IMMEDIATE')
        # Mensagens de redefinição vencidas não devem ser entregues nem guardar o link.
        c.execute("""UPDATE message SET body=NULL,state='expirado' WHERE kind='reset'
                     AND state IN ('pendente','erro','enviando') AND created<?""", (now - RESET_TTL,))
        # Reivindicações abandonadas (processo interrompido) voltam para a fila.
        c.execute("UPDATE message SET state='erro' WHERE state='enviando' AND next_at<?", (now - STALE,))
        rows = c.execute("""SELECT id,kind,dedup,recipient,subject,body,attempts FROM message
                            WHERE state IN ('pendente','erro') AND next_at<=? AND attempts<? ORDER BY id LIMIT ?""",
                         (now, MAX_ATTEMPTS, limit)).fetchall()
        rows = [dict(zip(('id', 'kind', 'dedup', 'recipient', 'subject', 'body', 'attempts'), r)) for r in rows]
        for r in rows:
            c.execute("UPDATE message SET state='enviando',next_at=? WHERE id=?", (now, r['id']))
    for r in rows:
        attempts = r['attempts'] + 1
        try:
            detail = str(backend.send(r))[:200]
        except Exception as exc:  # falha visível, sem conteúdo da mensagem no registro
            state = 'falhou' if attempts >= MAX_ATTEMPTS else 'erro'
            wait = BACKOFF[min(attempts - 1, len(BACKOFF) - 1)]
            with connect() as c:
                c.execute('UPDATE message SET state=?,attempts=?,next_at=?,last_error=? WHERE id=?',
                          (state, attempts, now + wait, exc.__class__.__name__, r['id']))
                c.execute('INSERT INTO delivery(message,at,backend,result,detail) VALUES(?,?,?,?,?)',
                          (r['id'], now, backend.name, 'falha', exc.__class__.__name__))
            stats[state] += 1
            continue
        state = 'simulado' if getattr(backend, 'simulated', False) else 'enviado'
        with connect() as c:
            c.execute('''UPDATE message SET state=?,attempts=?,sent_at=?,last_error=NULL,
                         body=CASE WHEN kind='reset' THEN NULL ELSE body END WHERE id=?''', (state, attempts, now, r['id']))
            c.execute('INSERT INTO delivery(message,at,backend,result,detail) VALUES(?,?,?,?,?)',
                      (r['id'], now, backend.name, state, detail))
        stats[state] += 1
    return stats


def label(dedup):
    kind, _, rest = dedup.partition(':')
    if kind in ('pedido', 'andamento'):
        return 'RM' + rest.split(':')[0]
    return {'reset': 'Redefinição de senha', 'direitos': 'Direitos do titular', 'teste': 'Teste de caixa'}.get(kind, kind)
