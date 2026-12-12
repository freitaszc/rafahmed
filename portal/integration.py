"""Integração opcional para o servidor de homologação."""
import os
from werkzeug.middleware.dispatcher import DispatcherMiddleware
from .portal import create_app

def mount(host):
    if os.environ.get('RAFAH_PORTAL_STAGE') != '1':
        return None
    dsn=os.environ.get('PORTAL_DATABASE_URL','')
    if not dsn.startswith(('postgres://','postgresql://')) or dsn==os.environ.get('DATABASE_URL'):
        raise RuntimeError('Configure uma base PostgreSQL exclusiva para homologação.')
    if not os.environ.get('PORTAL_SECRET') or os.environ['PORTAL_SECRET']==host.secret_key:
        raise RuntimeError('Use um segredo independente para o portal.')
    portal=create_app({'DATABASE':dsn,'SESSION_COOKIE_PATH':'/portal'})
    host.wsgi_app=DispatcherMiddleware(host.wsgi_app,{'/portal':portal})
    host.config['INSTITUTIONAL_PORTAL']=True
    return portal
