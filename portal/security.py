"""Segundo fator (TOTP, RFC 6238), resumos e limitação de tentativas do portal."""
import base64
import hmac
import secrets
import struct
import time
from hashlib import sha256

STEP = 30
DIGITS = 6


def digest(value):
    return sha256(value.encode()).hexdigest()


def new_totp_secret():
    return base64.b32encode(secrets.token_bytes(20)).decode().rstrip('=')


def _key(secret):
    secret = secret.strip().replace(' ', '').upper()
    return base64.b32decode(secret + '=' * (-len(secret) % 8))


def hotp(key, counter, digits=DIGITS):
    mac = hmac.new(key, struct.pack('>Q', counter), 'sha1').digest()
    offset = mac[-1] & 15
    code = (struct.unpack('>I', mac[offset:offset + 4])[0] & 0x7FFFFFFF) % (10 ** digits)
    return str(code).zfill(digits)


def totp(secret, at=None):
    return hotp(_key(secret), int((time.time() if at is None else at) // STEP))


def verify_totp(secret, code, last_step=0, at=None):
    """Retorna o passo aceito ou None. Aceita um passo de tolerância e recusa reutilização."""
    code = (code or '').strip().replace(' ', '')
    if not secret or len(code) != DIGITS or not code.isdigit():
        return None
    key = _key(secret)
    current = int((time.time() if at is None else at) // STEP)
    for step in (current - 1, current, current + 1):
        if step > (last_step or 0) and hmac.compare_digest(hotp(key, step), code):
            return step
    return None


def provisioning_uri(secret, account, issuer='RAFAHMED Portal'):
    from urllib.parse import quote
    return (f'otpauth://totp/{quote(issuer)}:{quote(account)}?secret={secret}'
            f'&issuer={quote(issuer)}&digits={DIGITS}&period={STEP}')


class Limiter:
    """Contagem de falhas por chave (resumo de e-mail, IP ou conta) em janela deslizante, no banco do portal."""

    def __init__(self, db, now):
        self.db, self.now = db, now

    def blocked(self, key, limit, window):
        row = self.db.execute('SELECT count(*) FROM attempt WHERE key=? AND at>?',
                              (key, self.now - window)).fetchone()
        return row[0] >= limit

    def fail(self, key):
        self.db.execute('INSERT INTO attempt(key,at) VALUES(?,?)', (key, self.now))

    def clear(self, key):
        self.db.execute('DELETE FROM attempt WHERE key=?', (key,))

    def purge(self, window=86400):
        self.db.execute('DELETE FROM attempt WHERE at<?', (self.now - window,))
