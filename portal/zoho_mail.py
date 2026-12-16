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
    def __init__(self):
        super().__init__()
        self.parts=[]
    def handle_data(self,data):
        self.parts.append(data)
    def handle_starttag(self,tag,attrs):
        if tag in ('div','br','p','li','tr'): self.parts.append('\n')

def number(value):
    if not re.fullmatch('[0-9]{1,25}',str(value)): abort(400)
    return str(value)

def install(app):
    @app.get('/email/retorno')
    @app.route('/email/',methods=['GET','POST'])
    def mailbox():
        if session.get('practice') or g.user['role'] not in ('staff','admin'): abort(403)
        client=os.getenv('ZOHO_CLIENT_ID')
        secret=os.getenv('ZOHO_CLIENT_SECRET')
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
        def call(method,url,**kw):
            resp=requests.request(method,url,timeout=(4,12),allow_redirects=False,**kw)
            if not 200<=resp.status_code<300: raise ValueError()
            payload=resp.json()
            if 'error' in payload or int(payload.get('status',{}).get('code',200))>=300: raise ValueError()
            return payload
        if action=='disconnect':
            session.pop('zmail',None)
            session.pop('zstate',None)
            return home()
        if action=='connect':
            state=secrets.token_urlsafe(32)
            session['zstate']=[state,int(time.time())]
            return redirect(AUTH+'auth?'+urlencode(dict(client_id=client,redirect_uri=CALLBACK,
                response_type='code',scope=SCOPE,state=state,access_type='online')),303)
        try:
            if request.path.endswith('/retorno'):
                state,stamp=session.pop('zstate',['',0])
                if not state or time.time()-stamp>600 or not secrets.compare_digest(state.encode(),request.args.get('state','').encode()): abort(403)
                if not request.args.get('code'): return home()
                token=call('POST',AUTH+'token',data=dict(code=request.args['code'],client_id=client,
                    client_secret=secret,redirect_uri=CALLBACK,grant_type='authorization_code'))['access_token']
                accounts=call('GET',API,headers={'Authorization':'Zoho-oauthtoken '+token})['data']
                match=[a for a in accounts if str(a.get('primaryEmailAddress','')).lower()==address]
                if len(match)!=1: return page(error='Use a conta corporativa vinculada ao seu perfil.')
                session['zmail']=cipher.encrypt(json.dumps([token,number(match[0]['accountId'])]).encode()).decode()
                return home()
            if not session.get('zmail'): return page()
            token,aid=json.loads(cipher.decrypt(session['zmail'].encode(),ttl=3300))
            headers={'Authorization':'Zoho-oauthtoken '+token}
            base=API+'/'+number(aid)
            def read(path,**params):
                return call('GET',base+path,headers=headers,params=params)['data']
            if action=='send':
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
            folders=read('/folders')
            kind='sent' if box=='sent' else 'inbox'
            folder=next(f for f in folders if str(f.get('folderType','')).lower()==kind or str(f.get('folderName','')).lower()==kind)
            fid=number(folder['folderId'])
            start=max(1,min(10001,request.args.get('start',1,type=int)))
            params=dict(folderId=fid,start=start,limit=20)
            if box=='unread': params['status']='unread'
            items=read('/messages/view',**params) or []
            if request.args.get('mid'):
                mid=number(request.args['mid'])
                msg=next(x for x in items if str(x['messageId'])==mid)
                path='/folders/'+fid+'/messages/'+mid
                parser=Plain()
                parser.feed(read(path+'/content')['content'])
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
                return page(connected=True,box=box,msg=msg,body=''.join(parser.parts),files=files,start=start)
            return page(connected=True,box=box,items=items,start=start)
        except InvalidToken:
            session.pop('zmail',None)
            return home()
        except (requests.RequestException,ValueError,KeyError,TypeError,StopIteration,AttributeError):
            error='Não foi possível confirmar o envio. Confira os enviados no Zoho antes de tentar novamente.' if action=='send' else 'Não foi possível abrir a caixa. Confira a autorização no Zoho.'
            return page(error=error)
