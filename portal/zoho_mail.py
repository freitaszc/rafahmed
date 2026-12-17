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

from html import escape
from urllib.parse import urlsplit, parse_qs
from werkzeug.utils import secure_filename

class MailImages(HTMLParser):
    def __init__(self,source):
        super().__init__()
        self.sources=[]
        self.feed(source)
        self.close()
    def handle_starttag(self,tag,attrs):
        if tag=='img':
            self.sources.append(dict(attrs).get('src') or '')

PAULO_SIGNATURE='https://www.rafahmed.com.br/static/assinaturas/27bdfdd59917055868feb2b31530ee89.png'

OFFICE_SIGNATURE='https://www.rafahmed.com.br/static/assinaturas/atendimento-561b9aceb41b.png'
PUBLIC_SIGNATURES=(PAULO_SIGNATURE,OFFICE_SIGNATURE)

def signature_image(src,aid,address):
    image=zoho_image(src,aid)
    if image and address=='paulo@rafahmed.com.br':
        filename=parse_qs(urlsplit(image).query).get('fileName',[''])[0]
        if filename.lower().endswith('assinatura_paulo_hd.png'):
            return PAULO_SIGNATURE
    return image

def zoho_image(src,aid):
    parts=urlsplit(src)
    if parts.scheme not in ('','https') or parts.netloc not in ('','mail.zoho.com'):
        return None
    if parts.path!='/zm/ImageSignature' or parse_qs(parts.query).get('accountId')!=[str(aid)]:
        return None
    return 'https://mail.zoho.com/zm/ImageSignature?'+parts.query

def install(app):
    class PortalRequest(app.request_class):
        @property
        def max_content_length(self):
            if self.endpoint=='mailbox' and self.method=='POST' and self.mimetype=='multipart/form-data':
                return 11*1024*1024
            return super().max_content_length
    app.request_class=PortalRequest
    @app.route('/email/atendimento/',methods=['GET','POST'])
    @app.get('/email/retorno')
    @app.route('/email/',methods=['GET','POST'])
    def mailbox():
        if session.get('practice') or g.user['role'] not in ('staff','admin'): abort(403)
        office=request.path.endswith('/atendimento/') or (
            request.path.endswith('/retorno') and request.args.get('state','').startswith('desk.'))
        primary=os.getenv('ZOHO_MAIL_USER_'+str(g.user['id']),'').strip().lower()
        allowed=g.user['role']=='admin' and primary=='paulo@rafahmed.com.br'
        if office and not allowed:
            abort(403)
        route='/email/atendimento/' if office else '/email/'
        mail_key,error_key,state_key=('desk_mail','desk_error','desk_state') if office else ('zmail','zerror','zstate')
        notice=request.method=='GET' and request.args.get('notice')=='1' and request.path.endswith(route)
        if notice and not session.get(mail_key):
            return '',204
        client=os.getenv('ZOHO_CLIENT_ID','').strip()
        secret=os.getenv('ZOHO_CLIENT_SECRET','').strip()
        user=str(g.user['id'])
        address='atendimento@rafahmed.com.br' if office else primary
        def page(**kw):
            return render_template('zoho_mail.html',address=address,office=office,allowed=allowed,route=route,**kw)
        if not (client and secret and re.fullmatch('[a-z0-9._-]+@rafahmed[.]com[.]br',address)):
            return page(waiting=True)
        import requests
        from cryptography.fernet import Fernet, InvalidToken
        key=hashlib.sha256((str(app.secret_key)+'|zoho|'+session['sid']+'|'+user+'|'+address).encode()).digest()
        cipher=Fernet(base64.urlsafe_b64encode(key))
        action=request.form.get('action') if request.method=='POST' else ''
        def home():
            return redirect(request.script_root+route,303)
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
            session.pop(mail_key,None)
            session.pop(state_key,None)
            session.pop(error_key,None)
            return home()
        if action=='connect':
            session.pop(error_key,None)
            state=('desk.' if office else '')+secrets.token_urlsafe(32)
            session[state_key]=[state,int(time.time())]
            return redirect(AUTH+'auth?'+urlencode(dict(client_id=client,redirect_uri=CALLBACK,
                response_type='code',scope=SCOPE,state=state,access_type='online',**({'prompt':'consent'} if office else {}))),303)
        try:
            if request.path.endswith('/retorno'):
                state,stamp=session.pop(state_key,['',0])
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
                if len(match)!=1:
                    session[error_key]=('O Zoho retornou outra conta. Use uma janela anônima e siga os passos abaixo.' if office else 'Use a conta corporativa vinculada ao seu perfil.')
                    return home()
                stage='vínculo da caixa'
                session[mail_key]=cipher.encrypt(json.dumps([token,number(match[0]['accountId'])]).encode()).decode()
                return home()
            if not notice and request.method=='GET' and error_key in session:
                return page(error=session.pop(error_key))
            if not session.get(mail_key): return page()
            token,aid=json.loads(cipher.decrypt(session[mail_key].encode(),ttl=3300))
            headers={'Authorization':'Zoho-oauthtoken '+token}
            base=API+'/'+number(aid)
            def read(path,**params):
                return call('GET',base+path,headers=headers,params=params)['data']
            def signatures():
                if address=='atendimento@rafahmed.com.br':
                    return [dict(id='office',name='Central de Atendimento',text='',image=OFFICE_SIGNATURE,missing=False)]
                raw=call('GET',API+'/signature',headers=headers)['data'] or []
                result=[]
                for item in (raw if isinstance(raw,list) else [raw]):
                    source=item.get('content') or ''
                    images=MailImages(source).sources
                    img=next((signature_image(s,aid,address) for s in images if zoho_image(s,aid)),None)
                    label=Plain().render(source)
                    if img or label:
                        result.append(dict(id=number(item['id']),name=item.get('name') or 'Assinatura',
                                           text=label,image=img,missing=bool(images and not img)))
                return result
            def choices():
                try:
                    return signatures()
                except (requests.RequestException,ValueError,KeyError,TypeError,AttributeError):
                    return []
            def picture(url,params=None):
                with requests.get(url,headers=headers,params=params,timeout=(3,8),stream=True,allow_redirects=False) as r:
                    if r.status_code!=200: abort(404)
                    data=r.raw.read(2097153)
                    if len(data)>2097152: abort(413)
                    for magic,mime in [(b'\x89PNG\r\n\x1a\n','image/png'),(b'\xff\xd8\xff','image/jpeg'),(b'GIF8','image/gif')]:
                        if data.startswith(magic):
                            return Response(data,mimetype=mime,headers={'Cache-Control':'private, no-store'})
                    abort(404)
            if action=='send':
                stage='preparação'
                to=request.form.get('to','').strip()
                subject=request.form.get('subject','').strip()
                body=request.form.get('body','').strip()
                if not re.fullmatch(r'[\w.+-]+@[\w.-]+\.[a-zA-Z]{2,}',to) or not subject or len(subject)>200 or '\n' in subject or '\r' in subject or not body: abort(400)
                def problem(reason):
                    return page(connected=True,box='write',signatures=choices(),warning=reason,
                                reply_id=request.form.get('reply','')),400
                if len(body)>5000: return problem('Reduza a mensagem para 5.000 caracteres.')
                uploads=[f for f in request.files.getlist('files') if f.filename]
                if len(uploads)>5: return problem('Selecione até cinco arquivos.')
                parts=[]
                remaining=10*1024*1024
                for f in uploads:
                    name=secure_filename(f.filename)
                    if not name or '.' not in name or name.rsplit('.',1)[-1].lower() not in ('pdf','doc','docx','xls','xlsx','ppt','pptx','csv','txt','jpg','jpeg','png','zip'):
                        return problem('Formato de arquivo não aceito.')
                    data=f.read(remaining+1)
                    remaining-=len(data)
                    if not data or remaining<0: return problem('Verifique se há arquivos vazios ou acima do limite total de 10 MB.')
                    parts.append(('attach',(name,data,'application/octet-stream')))
                content='<div>'+escape(body).replace('\n','<br>')+'</div>'
                selected=request.form.get('signature','')
                if selected:
                    sig=next((s for s in choices() if s['id']==selected),None)
                    if not sig: return problem('A assinatura ficou indisponível. Confira antes de enviar.')
                    if sig['image']:
                        content+='<br><img width="550" style="max-width:100%;height:auto" alt="'+escape(address)+'" src="'+escape(sig['image'])+'">'
                    if sig['text']: content+='<br>'+escape(sig['text']).replace('\n','<br>')
                payload=dict(fromAddress=address,toAddress=to,subject=subject,content=content,mailFormat='html')
                if parts:
                    stage='anexos'
                    try:
                        stored=call('POST',base+'/messages/attachments',headers=headers,
                            params={'uploadType':'multipart','isInline':'false'},files=parts)['data']
                        if isinstance(stored,dict): stored=[stored]
                        if len(stored)!=len(parts): raise ValueError()
                        payload['attachments']=[{k:f[k] for k in ('storeName','attachmentPath','attachmentName')} for f in stored]
                    except (requests.RequestException,KeyError,TypeError,ValueError,AttributeError):
                        return problem('O Zoho não confirmou os anexos. Nada foi enviado. Selecione os arquivos novamente.')
                stage='envio'
                path='/messages'
                if request.form.get('reply'):
                    path+='/'+number(request.form['reply'])
                    payload['action']='reply'
                call('POST',base+path,headers=headers,json=payload)
                return redirect(request.script_root+route+'?box=sent',303)
            box=request.args.get('box','inbox')
            if box not in ('inbox','unread','sent','write'): abort(400)
            if box=='write': return page(connected=True,box=box,signatures=choices())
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
                source=read(path+'/content')['content']
                body=parser.render(source)
                images=MailImages(source).sources
                pics=[s for s in images if s in PUBLIC_SIGNATURES or s.startswith('cid:') or zoho_image(s,aid)][:6]
                if request.args.get('pic'):
                    idx=int(number(request.args['pic']))
                    if idx>=len(pics): abort(404)
                    src=pics[idx]
                    if src in PUBLIC_SIGNATURES: return redirect(src,302)
                    if src.startswith('cid:'):
                        return picture(base+path+'/inline',{'contentId':src[4:].strip('<>')})
                    return picture(zoho_image(src,aid))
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
                    name=secure_filename(file['attachmentName']) or 'arquivo'
                    return Response(data,mimetype='application/octet-stream',headers={'Content-Disposition':'attachment; filename="'+name+'"'})
                return page(connected=True,box=box,msg=msg,body=body,files=files,start=start,pics=pics,signatures=choices() if box!='sent' else [])
            return page(connected=True,box=box,items=items,start=start)
        except InvalidToken:
            if notice: return '',204
            session.pop(mail_key,None)
            return home()
        except (requests.RequestException,ValueError,KeyError,TypeError,StopIteration,AttributeError):
            if notice: return '',503
            app.logger.warning('Zoho Mail: %s (%s)',stage,reason)
            if request.path.endswith('/retorno'):
                session[error_key]=f'Falha na conexão com o Zoho durante a etapa de {stage} ({reason}).'
                return home()
            error='Não foi possível confirmar o envio. Confira os enviados no Zoho antes de tentar novamente.' if action=='send' else f'Não foi possível abrir a caixa. Etapa de {stage} ({reason}).'
            return page(error=error)
