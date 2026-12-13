"""Montagem opcional do portal em /portal no aplicativo existente.

Desligado por padrão. RAFAH_PORTAL_STAGE=1 liga a homologação; RAFAH_PORTAL_MODE=production
liga o modo de produção, que valida configuração e esquema antes de montar. Use safe_mount no
aplicativo clínico: qualquer falha do portal é registrada e o site e o /login seguem funcionando.
"""
import logging
from werkzeug.middleware.dispatcher import DispatcherMiddleware
from .config import mode_from_env, check

log=logging.getLogger('rafah_portal')

def mount(host):
    mode=mode_from_env()
    if not mode:
        return None
    problems=check(mode,host_secret=host.secret_key,host_debug=host.debug)
    if problems:
        raise RuntimeError(' '.join(problems))
    import os
    from .portal import create_app
    portal=create_app({'DATABASE':os.environ['PORTAL_DATABASE_URL'],'SESSION_COOKIE_PATH':'/portal','PORTAL_MODE':mode})
    if mode=='production':
        ready(portal)
    host.wsgi_app=DispatcherMiddleware(host.wsgi_app,{'/portal':portal})
    host.config['INSTITUTIONAL_PORTAL']=True
    host.config['INSTITUTIONAL_PORTAL_MODE']=mode
    return portal

def ready(portal):
    """Teste de inicialização: banco acessível e migrações aplicadas na versão esperada."""
    from . import migrations
    with portal.connect() as c:
        version=migrations.current(c)
        admin=version and c.execute("SELECT 1 FROM account WHERE role='admin' AND active=1").fetchone()
    if version!=migrations.LATEST:
        raise RuntimeError(f'Esquema do portal na versão {version}, esperado {migrations.LATEST}. Execute migrate-portal.')
    if not admin:
        raise RuntimeError('Nenhum administrador ativo. Execute init-portal pelo console seguro.')

def safe_mount(host):
    """Monta o portal sem nunca impedir o aplicativo clínico de iniciar."""
    try:
        return mount(host)
    except Exception as exc:
        host.config['INSTITUTIONAL_PORTAL']=False
        message=str(exc).splitlines()[0][:300] if str(exc) else ''
        host.logger.error('Portal institucional desativado nesta inicialização: %s %s',exc.__class__.__name__,message)
        return None
