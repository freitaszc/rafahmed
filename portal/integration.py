"""Isolate the institutional portal from the legacy application."""
import os
from urllib.parse import urlsplit
import re
from werkzeug.middleware.dispatcher import DispatcherMiddleware
from .portal import create_app

def mount(host):
    live=os.getenv('RAFAH_PORTAL_LIVE')=='1'
    stage=os.getenv('RAFAH_PORTAL_STAGE')=='1'
    if not live and not stage:
        return None
    dsn=os.getenv('PORTAL_DATABASE_URL','')
    key=os.getenv('PORTAL_SECRET','')
    if not dsn.startswith(('postgres://','postgresql://')) or dsn==os.getenv('DATABASE_URL'):
        raise RuntimeError('Banco do portal não configurado.')
    if not key or key==host.secret_key:
        raise RuntimeError('Use um segredo independente para o portal.')
    if live:
        url=urlsplit(dsn)
        if (stage or host.debug or len(key)<48 or not url.password or
            not re.fullmatch(r'aws-[0-9]+-sa-east-1\.pooler\.supabase\.com',url.hostname or '') or
            url.username!='rafah_portal_app.xrsamgichtsyixybuixz' or url.port!=5432 or
            url.path!='/postgres' or url.query not in ('','sslmode=require') or url.fragment):
            raise RuntimeError('Verifique a configuração exclusiva do portal.')
        dsn=dsn.split('?')[0]+'?sslmode=require'
    portal=create_app({'DATABASE':dsn,'SESSION_COOKIE_PATH':'/portal','PORTAL_LIVE':live})
    host.wsgi_app=DispatcherMiddleware(host.wsgi_app,{'/portal':portal})
    host.config['INSTITUTIONAL_PORTAL']=True
    return portal
