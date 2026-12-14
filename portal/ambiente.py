"""Escuta coletiva das condições de trabalho, versão 1."""
import hmac
import json
from datetime import datetime
from zoneinfo import ZoneInfo
from flask import g, abort, request, redirect, url_for, flash, render_template

DDL = """
CREATE TABLE work_cycle(id INTEGER PRIMARY KEY, org INTEGER NOT NULL REFERENCES org(id),
 opened TEXT NOT NULL, closed TEXT, totals TEXT NOT NULL, volume INTEGER NOT NULL DEFAULT 0);
CREATE UNIQUE INDEX work_open ON work_cycle(org) WHERE closed IS NULL;
CREATE TABLE work_receipt(cycle INTEGER NOT NULL REFERENCES work_cycle(id), stamp TEXT NOT NULL,
 PRIMARY KEY(cycle,stamp));
CREATE TABLE work_action(id INTEGER PRIMARY KEY, cycle INTEGER NOT NULL REFERENCES work_cycle(id),
 item INTEGER NOT NULL, responsible TEXT NOT NULL, deadline TEXT NOT NULL, state INTEGER NOT NULL DEFAULT 0,
 UNIQUE(cycle,item));
"""
ITEMS = (
 ('Carga de trabalho','O volume de tarefas ultrapassou o tempo disponível?', 'Rever prioridades e distribuir a carga com a equipe.'),
 ('Jornada','Foi necessário trabalhar além da jornada prevista?', 'Revisar escalas, prazos e cobertura de ausências.'),
 ('Pausas','O ritmo impediu pausas para recuperação?', 'Planejar substituições e garantir intervalos.'),
 ('Autonomia','Faltou liberdade para organizar a sequência das tarefas?', 'Definir com a equipe onde é possível ajustar a rotina.'),
 ('Papéis','Você recebeu orientações incompatíveis entre si?', 'Alinhar responsabilidades e esclarecer a ordem de prioridade.'),
 ('Apoio','Faltou apoio da liderança diante de dificuldades?', 'Reservar tempo de supervisão e definir canais de apoio.'),
 ('Convivência','Houve conflitos que dificultaram a cooperação?', 'Revisar acordos de trabalho e oferecer mediação segura.'),
 ('Respeito','Você presenciou ou sofreu humilhações ou intimidações no trabalho?', 'Revisar a prevenção ao assédio e os canais protegidos de acolhimento.'),
 ('Conduta sexual','Houve comentários ou abordagens sexuais indesejadas no ambiente de trabalho?', 'Reforçar canais independentes de denúncia e proteção contra retaliação.'),
 ('Discriminação','Você observou tratamento discriminatório no trabalho?', 'Revisar critérios de gestão e práticas de prevenção à discriminação.'),
 ('Segurança para falar','O receio de retaliação dificultou comunicar problemas?', 'Criar escuta protegida e acompanhar possíveis retaliações.'),
 ('Demandas emocionais','Você precisou lidar com situações emocionalmente difíceis sem suporte adequado?', 'Organizar suporte e rodízio nas atividades mais exigentes.'),
 ('Ambiente físico','Ruído, calor ou iluminação inadequada dificultaram seu trabalho?', 'Solicitar avaliação técnica das condições físicas no local.'),
 ('Ergonomia','A atividade exigiu posturas desconfortáveis ou movimentos repetitivos sem alternância?', 'Revisar o posto e a organização das tarefas com a equipe de ergonomia.'),
 ('Recursos','Faltaram equipamentos ou materiais necessários para trabalhar com segurança?', 'Verificar disponibilidade, manutenção e reposição de recursos.'),
 ('Mudanças','Mudanças na rotina ocorreram sem orientação suficiente?', 'Antecipar a comunicação e preparar a equipe antes das mudanças.'))
OPTIONS=('Nunca','Raramente','Às vezes','Frequentemente','Sempre','Prefiro não responder')
TEAMS=('Gestão da instituição','Saúde e segurança do trabalho','Recursos humanos','Equipe RAFAHMED')
STATES=('Planejada','Em andamento','Em avaliação','Concluída')
MINIMUM=10

def register(app):
    @app.route('/ambiente',methods=['GET','POST'])
    def ambiente():
        u=g.user
        admin=u['role']=='admin'
        member=u['role']=='member'
        if not (admin or member or u['role']=='manager'):
            abort(403)
        db=g.conn
        def rows(sql,*params):
            return db.execute(sql,params).fetchall()
        def one(sql,*params):
            return db.execute(sql,params).fetchone()
        def number(key):
            raw=request.form.get(key,'')
            if not raw.isascii() or not raw.isdigit() or len(raw)>9:
                abort(400)
            return int(raw)
        orgs=rows('SELECT id,name FROM org WHERE ? OR id=? ORDER BY name',admin,u['org'])
        org=request.args.get('org',type=int) if admin else u['org']
        if request.method=='POST' and admin:
            org=number('org')
        name=next((o['name'] for o in orgs if o['id']==org),None)
        if not name and (not admin or org is not None or request.method=='POST'):
            abort(403)
        date=datetime.now(ZoneInfo('America/Sao_Paulo')).date()
        current=one('SELECT id,opened FROM work_cycle WHERE org=? AND closed IS NULL',org)
        def stamp(cid):
            return hmac.digest(app.secret_key.encode(),f"work-v1:{cid}:{u['id']}".encode(),'sha256').hex()
        def back(message):
            db.commit()
            flash(message)
            return redirect(url_for('ambiente',org=org if admin else None))
        if request.method=='POST':
            action=request.form.get('action')
            if action=='open' and admin:
                if current or request.form.get('review')!='yes':
                    abort(400)
                db.execute('INSERT INTO work_cycle(org,opened,totals) VALUES(?,?,?)',
                           (org,date.isoformat(),json.dumps([[0]*5 for _ in ITEMS])))
                return back('Pesquisa aberta para os participantes desta instituição.')
            cid=number('cycle')
            cycle=one('SELECT * FROM work_cycle WHERE id=? AND org=?',cid,org)
            if not cycle:
                abort(403)
            if action=='answer' and member and not cycle['closed']:
                votes=[number(f'q{i}') for i in range(len(ITEMS))]
                if any(v>=len(OPTIONS) for v in votes) or request.form.get('review')!='yes':
                    abort(400)
                if not db.execute('INSERT INTO work_receipt VALUES(?,?) ON CONFLICT DO NOTHING',
                                  (cid,stamp(cid))).rowcount:
                    return back('Sua participação já foi registrada.')
                totals=json.loads(cycle['totals'])
                for i,v in enumerate(votes):
                    if v<5:
                        totals[i][v]+=1
                db.execute('UPDATE work_cycle SET volume=volume+1,totals=? WHERE id=?',(json.dumps(totals),cid))
                return back('Participação registrada. Obrigado por contribuir.')
            if action=='close' and admin and not cycle['closed'] and request.form.get('confirm')=='yes':
                db.execute('UPDATE work_cycle SET closed=? WHERE id=?',(date.isoformat(),cid))
                db.execute('DELETE FROM work_receipt WHERE cycle=?',(cid,))
                return back('Pesquisa encerrada. A divulgação respeita o mínimo por pergunta.')
            if action=='plan' and not member and cycle['closed']:
                item=number('item')
                state=number('state')
                team=request.form.get('team')
                try:
                    due=datetime.strptime(request.form.get('deadline',''),'%Y-%m-%d').date()
                except ValueError:
                    abort(400)
                if (item>=len(ITEMS) or state>=len(STATES) or team not in TEAMS or
                        sum(json.loads(cycle['totals'])[item])<MINIMUM):
                    abort(400)
                db.execute("""INSERT INTO work_action(cycle,item,responsible,deadline,state) VALUES(?,?,?,?,?)
                    ON CONFLICT(cycle,item) DO UPDATE SET responsible=excluded.responsible,
                    deadline=excluded.deadline,state=excluded.state""",(cid,item,team,due.isoformat(),state))
                return back('Plano de ação atualizado.')
            abort(403)
        answered=member and current and one('SELECT 1 FROM work_receipt WHERE cycle=? AND stamp=?',current['id'],stamp(current['id']))
        report=[]
        cycles=[]
        selected=None
        if name and not member:
            cycles=rows('SELECT id,opened,closed FROM work_cycle WHERE org=? AND closed IS NOT NULL ORDER BY id DESC',org)
            if cycles:
                cid=request.args.get('cycle',default=cycles[0]['id'],type=int)
                selected=one('SELECT * FROM work_cycle WHERE id=? AND org=? AND closed IS NOT NULL',cid,org)
                if not selected:
                    abort(403)
                plans={p['item']:p for p in rows('SELECT * FROM work_action WHERE cycle=?',cid)}
                for i,counts in enumerate(json.loads(selected['totals'])):
                    if sum(counts)>=MINIMUM:
                        report.append((round(100*sum(counts[3:])/sum(counts)),i,plans.get(i)))
                report.sort(key=lambda row:-row[0])
        return render_template('ambiente.html',orgs=orgs,org=org,name=name,admin=admin,member=member,
            current=current,answered=answered,items=ITEMS,options=OPTIONS,teams=TEAMS,states=STATES,
            cycles=cycles,selected=selected,report=report,minimum=MINIMUM,today=date.isoformat())
