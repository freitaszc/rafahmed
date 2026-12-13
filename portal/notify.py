"""Fila de mensagens do portal (outbox). Conteúdo mínimo: protocolo e link autenticado."""
import time


def enqueue(db, kind, dedup, recipient, subject, body):
    """Registra uma mensagem uma única vez por chave de deduplicação. Retorna True se criada."""
    if db.execute('SELECT 1 FROM message WHERE dedup=?', (dedup,)).fetchone():
        return False
    db.execute('''INSERT INTO message(kind,dedup,recipient,subject,body,created,next_at)
                  VALUES(?,?,?,?,?,?,0)''', (kind, dedup, recipient, subject, body, int(time.time())))
    return True
