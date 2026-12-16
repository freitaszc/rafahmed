"""Zoho Mail, US region. Only explicit portal ID to mailbox bindings."""
import os, json, re, secrets, time, hashlib, base64
from urllib.parse import urlencode
from html.parser import HTMLParser
from flask import session, g, request, redirect, url_for, render_template, abort, Response

AUTH='https://accounts.zoho.com/oauth/v2/'
API='https://mail.zoho.com/api/accounts'
CALLBACK='https://www.rafahmed.com.br/portal/email/retorno'
SCOPE='ZohoMail.accounts.READ,ZohoMail.folders.READ,ZohoMail.messages.READ,ZohoMail.messages.CREATE'

class Plain(HTMLParser):
    """Compact HTML layout for the escaped plain-text reader."""
    blocks={'div','li','tr','section','article','blockquote','ul','ol','table','header','footer'}
    paragraphs={'p','h1','h2','h3','h4','h5','h6'}

    def __init__(self):
        super().__init__()
        self.parts=[]
        self.hidden=None
        self.pre=False
        self.breaks=0
        self.space=False
        self.html=False

    def handle_data(self,data):
        if self.hidden:
            return
        if self.pre:
            self.parts.append(data)
            return
        text=re.sub(r'\s+', ' ', data)
        if text.strip():
            if self.parts:
                if self.breaks:
                    self.parts.append('\n'*self.breaks)
                elif self.space or text.startswith(' '):
                    self.parts.append(' ')
            self.parts.append(text.strip())
            self.breaks=0
            self.space=text.endswith(' ')
        elif text:
            self.space=True

    def handle_starttag(self,tag,attrs):
        self.html=True
        if self.hidden:
            return
        if tag in ('script','style','head','title'):
            self.hidden=tag
        elif tag=='pre':
            if self.parts:
                self.parts.append('\n')
            self.pre=True
            self.breaks=0
        elif tag=='br':
            if self.pre:
                self.parts.append('\n')
            else:
                self.breaks=min(2,self.breaks+1)
        elif tag in self.paragraphs:
            self.breaks=2
        elif tag in self.blocks:
            self.breaks=max(1,self.breaks)
        elif tag in ('td','th'):
            self.space=True

    def handle_endtag(self,tag):
        if self.hidden:
            if tag==self.hidden:
                self.hidden=None
            return
        if tag=='pre':
            self.pre=False
            self.breaks=1
        elif tag in self.blocks or tag in self.paragraphs:
            self.breaks=max(self.breaks,2 if tag in self.paragraphs else 1)

    def render(self,source):
        self.feed(source)
        self.close()
        if self.html:
            return ''.join(self.parts).strip('\n')
        return re.sub(r'\n(?:[ \t]*\n)+','\n\n',source.replace('\r\n','\n')).strip()

def number(value):
    if not re.fullmatch('[0-9]{1,25}',str(value)): abort(400)
    return str(value)

def install(app):
    @app.get('/email/retorno')
    @app.route('/email/',methods=['GET','POST'])
    def mailbox():
        if session.get('practice') or g.user['role'] not in ('staff','admin'): abort(403)
        notice=request.method=='GET' and request.args.get('notice')=='1' and request.path.endswith('/email/')
        if notice and not session.get('zmail'):
            return '',204
        client=os.getenv('ZOHO_CLIENT_ID','').strip()
        secret=os.getenv('ZOHO_CLIENT_SECRET','').strip()
        user=str(g.user['id'])
        address=os.getenv('ZOHO_MAIL_USER_'+user,'').strip().lower()
        def page(**kw):
            return render_template('zoho_mail.html',address=address,**kw)
        if not (client and secret and re.fullmatch('[a-z0-9._-]+@rafahmed[.]com[.]br',address)):
            return page(waiting=True)
        import requests
        from cryptography.fernet import Fernet, InvalidToken
        key=hashlib.sha256((str(app.secret_key)+'|zoho|'+session['sid']+'|'+user+'|'+address).encode()).digest()
        cipher=Fernet(base64.urlsafe_b64encode(key))
        action=request.form.get('action') if request.method=='POST' else ''
        def home():
            return redirect(request.script_root+'/email/',303)
        stage='sessão'
        reason='resposta inesperada'
        def call(method,url,**kw):
            nonlocal reason
            reason='falha de comunicação'
            resp=requests.request(method,url,timeout=(4,12),allow_redirects=False,**kw)
            reason='HTTP '+str(int(resp.status_code))
            if 200<=resp.status_code<300:
                reason='resposta inesperada'
            payload=resp.json()
            if not isinstance(payload,dict): raise ValueError()
            if 'error' in payload:
                code=payload['error']
                if code in ('invalid_client','invalid_client_secret','invalid_code','invalid_grant',
                            'invalid_scope','invalid_redirect_uri','access_denied','invalid_token'):
                    reason=code
                raise ValueError()
            if not 200<=resp.status_code<300: raise ValueError()
            status=int(payload.get('status',{}).get('code',200))
            if 300<=status:
                if status<=599: reason='Zoho '+str(status)
                raise ValueError()
            return payload
        if action=='disconnect':
            session.pop('zmail',None)
            session.pop('zstate',None)
            session.pop('zerror',None)
            return home()
        if action=='connect':
            session.pop('zerror',None)
            state=secrets.token_urlsafe(32)
            session['zstate']=[state,int(time.time())]
            return redirect(AUTH+'auth?'+urlencode(dict(client_id=client,redirect_uri=CALLBACK,
                response_type='code',scope=SCOPE,state=state,access_type='online')),303)
        try:
            if request.path.endswith('/retorno'):
                state,stamp=session.pop('zstate',['',0])
                if not state or time.time()-stamp>600 or not secrets.compare_digest(state.encode(),request.args.get('state','').encode()): abort(403)
                stage='autorização'
                if not request.args.get('code'):
                    reason='código ausente'
                    raise ValueError()
                stage='troca do código'
                token=call('POST',AUTH+'token',data=dict(code=request.args['code'],client_id=client,
                    client_secret=secret,redirect_uri=CALLBACK,grant_type='authorization_code'))['access_token']
                stage='consulta da conta'
                accounts=call('GET',API,headers={'Authorization':'Zoho-oauthtoken '+token})['data']
                match=[a for a in accounts if str(a.get('primaryEmailAddress','')).lower()==address]
                if len(match)!=1: return page(error='Use a conta corporativa vinculada ao seu perfil.')
                stage='vínculo da caixa'
                session['zmail']=cipher.encrypt(json.dumps([token,number(match[0]['accountId'])]).encode()).decode()
                return home()
            if not notice and request.method=='GET' and 'zerror' in session:
                return page(error=session.pop('zerror'))
            if not session.get('zmail'): return page()
            token,aid=json.loads(cipher.decrypt(session['zmail'].encode(),ttl=3300))
            headers={'Authorization':'Zoho-oauthtoken '+token}
            base=API+'/'+number(aid)
            def read(path,**params):
                return call('GET',base+path,headers=headers,params=params)['data']
            if action=='send':
                stage='envio'
                to=request.form.get('to','').strip()
                subject=request.form.get('subject','').strip()
                body=request.form.get('body','').strip()
                if not re.fullmatch(r'[\w.+-]+@[\w.-]+\.[a-zA-Z]{2,}',to) or not subject or len(subject)>200 or '\n' in subject or '\r' in subject or not body: abort(400)
                payload=dict(fromAddress=address,toAddress=to,subject=subject,content=body,mailFormat='plaintext')
                path='/messages'
                if request.form.get('reply'):
                    path+='/'+number(request.form['reply'])
                    payload['action']='reply'
                call('POST',base+path,headers=headers,json=payload)
                return redirect(request.script_root+'/email/?box=sent',303)
            box=request.args.get('box','inbox')
            if box not in ('inbox','unread','sent','write'): abort(400)
            if box=='write': return page(connected=True,box=box)
            stage='consulta das pastas'
            if notice:
                db_conn=getattr(g,'conn',None)
                if db_conn is not None:
                    db_conn.close()
                    del g.conn
                folders=read('/folders')
                inbox=next(f for f in folders if str(f.get('folderType','')).lower()=='inbox' or str(f.get('folderName','')).lower()=='inbox')
                latest=read('/messages/view',folderId=number(inbox['folderId']),start=1,limit=1) or []
                stamp=int(latest[0]['receivedTime']) if latest else 0
                return {'latest':stamp,'scope':hashlib.sha256(key).hexdigest()[:24]},200,{'Cache-Control':'no-store'}
            folders=read('/folders')
            kind='sent' if box=='sent' else 'inbox'
            folder=next(f for f in folders if str(f.get('folderType','')).lower()==kind or str(f.get('folderName','')).lower()==kind)
            fid=number(folder['folderId'])
            start=max(1,min(10001,request.args.get('start',1,type=int)))
            params=dict(folderId=fid,start=start,limit=20)
            if box=='unread': params['status']='unread'
            stage='consulta das mensagens'
            items=read('/messages/view',**params) or []
            if request.args.get('mid'):
                mid=number(request.args['mid'])
                msg=next(x for x in items if str(x['messageId'])==mid)
                path='/folders/'+fid+'/messages/'+mid
                parser=Plain()
                body=parser.render(read(path+'/content')['content'])
                files=[]
                if str(msg.get('hasAttachment'))=='1':
                    files=read(path+'/attachmentinfo').get('attachments',[])
                if request.args.get('file'):
                    fileid=number(request.args['file'])
                    file=next(x for x in files if str(x['attachmentId'])==fileid)
                    with requests.get(base+path+'/attachments/'+fileid,headers=headers,timeout=15,allow_redirects=False,stream=True) as r:
                        if r.status_code!=200: raise ValueError()
                        data=r.raw.read(10485761)
                        if len(data)>10485760: abort(413)
                    from werkzeug.utils import secure_filename
                    name=secure_filename(file['attachmentName']) or 'arquivo'
                    return Response(data,mimetype='application/octet-stream',headers={'Content-Disposition':'attachment; filename="'+name+'"'})
                return page(connected=True,box=box,msg=msg,body=body,files=files,start=start)
            return page(connected=True,box=box,items=items,start=start)
        except InvalidToken:
            if notice: return '',204
            session.pop('zmail',None)
            return home()
        except (requests.RequestException,ValueError,KeyError,TypeError,StopIteration,AttributeError):
            if notice: return '',503
            app.logger.warning('Zoho Mail: %s (%s)',stage,reason)
            if request.path.endswith('/retorno'):
                session['zerror']=f'Falha na conexão com o Zoho durante a etapa de {stage} ({reason}).'
                return home()
            error='Não foi possível confirmar o envio. Confira os enviados no Zoho antes de tentar novamente.' if action=='send' else f'Não foi possível abrir a caixa. Etapa de {stage} ({reason}).'
            return page(error=error)
