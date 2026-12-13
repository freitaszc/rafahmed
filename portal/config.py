"""Validação da configuração do portal. Nenhuma mensagem inclui valores de segredos ou URLs de conexão."""
import os
from urllib.parse import urlsplit

PG = ('postgres://', 'postgresql://')
MIN_SECRET = 32


def mode_from_env(env=None):
    """'production', 'stage' ou None (desligado, padrão)."""
    env = os.environ if env is None else env
    mode = (env.get('RAFAH_PORTAL_MODE') or '').strip().lower()
    stage = env.get('RAFAH_PORTAL_STAGE') == '1'
    if mode and mode != 'production':
        raise RuntimeError('RAFAH_PORTAL_MODE aceita somente o valor production.')
    if mode == 'production' and stage:
        raise RuntimeError('Defina RAFAH_PORTAL_MODE=production ou RAFAH_PORTAL_STAGE=1, não ambos.')
    return 'production' if mode else ('stage' if stage else None)


def _target(url):
    try:
        parts = urlsplit(url.replace('postgres://', 'postgresql://', 1))
        return ((parts.hostname or '').lower(), parts.port or 5432, parts.path.lstrip('/'))
    except ValueError:
        return None


def same_database(a, b):
    if not a or not b:
        return False
    if a.strip() == b.strip():
        return True
    ta, tb = _target(a), _target(b)
    return bool(ta and tb and ta == tb)


def check(mode, env=None, host_secret=None, host_debug=False):
    """Lista de problemas que impedem a montagem do portal no modo indicado."""
    env = os.environ if env is None else env
    problems = []
    dsn = env.get('PORTAL_DATABASE_URL', '')
    if not dsn.startswith(PG):
        problems.append('PORTAL_DATABASE_URL deve apontar para um PostgreSQL exclusivo do portal.')
    elif same_database(dsn, env.get('DATABASE_URL', '')):
        problems.append('PORTAL_DATABASE_URL não pode ser o mesmo banco do aplicativo clínico (DATABASE_URL).')
    secret = env.get('PORTAL_SECRET', '')
    if len(secret) < MIN_SECRET:
        problems.append(f'PORTAL_SECRET precisa de pelo menos {MIN_SECRET} caracteres.')
    elif secret in {host_secret, env.get('APP_SECRET_KEY'), env.get('SECRET_KEY')}:
        problems.append('PORTAL_SECRET deve ser diferente do segredo do aplicativo clínico.')
    if mode == 'production':
        base = env.get('PORTAL_BASE_URL', '')
        if not base.startswith('https://') or not urlsplit(base).hostname:
            problems.append('PORTAL_BASE_URL deve ser o endereço HTTPS público do portal (ex.: https://dominio/portal).')
        if host_debug or env.get('FLASK_DEBUG') == '1' or env.get('FLASK_ENV') == 'development':
            problems.append('Modo debug ativo. Desative antes de ligar o portal em produção.')
        backend = env.get('PORTAL_MAIL_BACKEND', 'dryrun')
        if backend not in ('dryrun', 'smtp'):
            problems.append('PORTAL_MAIL_BACKEND aceita dryrun ou smtp.')
        if backend == 'smtp' and not (env.get('PORTAL_SMTP_HOST') and env.get('PORTAL_MAIL_FROM')):
            problems.append('Backend smtp exige PORTAL_SMTP_HOST e PORTAL_MAIL_FROM.')
        if env.get('PORTAL_SURVEY_ENABLED') == '1':
            problems.append('A pesquisa de ambiente de trabalho não está liberada (instrumento aprovado pendente).')
    return problems


def check_app(app):
    """Conferência final do app do portal em produção."""
    c = app.config
    problems = []
    if c.get('TESTING') or app.debug:
        problems.append('TESTING/debug não são permitidos em produção.')
    if not c.get('REQUIRE_TOTP'):
        problems.append('O segundo fator é obrigatório em produção.')
    if not (c.get('SESSION_COOKIE_SECURE') and c.get('SESSION_COOKIE_HTTPONLY')):
        problems.append('Cookies do portal devem ser Secure e HttpOnly.')
    if not str(c.get('DATABASE', '')).startswith(PG):
        problems.append('Produção exige PostgreSQL.')
    if not str(c.get('BASE_URL') or '').startswith('https://'):
        problems.append('PORTAL_BASE_URL HTTPS obrigatório.')
    return problems
