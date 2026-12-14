import sqlite3, tempfile, sys, unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from portal.portal import create_app
from portal.ambiente import ITEMS,TEAMS

class Ambiente(unittest.TestCase):
    def test_cycle(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=tmp+'/test.db'
            app=create_app(dict(TESTING=True,DATABASE=path,SECRET_KEY='z'*48,SESSION_COOKIE_SECURE=False))
            self.assertEqual(app.test_cli_runner().invoke(args=['init-portal','a@example.org','--password','dummy-password']).exit_code,0)
            with sqlite3.connect(path) as db:
                db.execute("insert into org(name,kind) values('Alfa','Empresa'),('Beta','Igreja')")
                for i in range(2,16):
                    role,org={2:('manager',1),3:('manager',2),4:('staff',None),5:('member',2)}.get(i,('member',1))
                    db.execute("insert into account(name,email,password,role,org) values(?,?,'x',?,?)",('p'+str(i),str(i)+'@example.org',role,org))
            c=app.test_client()
            def visit(uid,action=None,status=302,**data):
                with c.session_transaction() as ses:
                    ses.update(uid=uid,version=1,sid='test-session',csrf='dummy')
                if action:
                    r=c.post('/ambiente',data=dict(csrf='dummy',action=action,**data))
                    self.assertEqual(r.status_code,status)
                else:
                    return c.get('/ambiente?org=1')
            self.assertEqual(visit(4).status_code,403)
            visit(2,'open',403,org=1,review='yes',cycle=1)
            visit(1,'open',org=1,review='yes')
            visit(1,'open',400,org=1,review='yes')
            self.assertIn('q15',visit(6).text)
            data={f'q{i}':3 for i in range(len(ITEMS))}
            data.update(review='yes',cycle=1)
            visit(5,'answer',403,**data)
            visit(6,'answer',400,**dict(data,q0=9))
            for i in range(6,16):
                visit(i,'answer',**dict(data,q1=5 if i==6 else 4,q0=1 if i<11 else 4))
            visit(6,'answer',**data)
            self.assertNotIn('class="bar"',visit(2).text)
            visit(2,'close',403,cycle=1,confirm='yes')
            visit(1,'close',cycle=1,org=1,confirm='yes')
            visit(6,'answer',403,**data)
            r=visit(2).text
            self.assertIn('50%',r)
            self.assertEqual(r.count('class="bar"'),len(ITEMS)-1)
            self.assertNotIn('class="bar"',visit(3).text)
            spec=dict(team=TEAMS[0],deadline='2030-01-01',cycle=1,state=1)
            visit(3,'plan',403,item=0,**spec)
            visit(2,'plan',400,item=1,**spec)
            visit(2,'plan',item=0,**spec)
            self.assertIn('Em andamento',visit(1).text)
            with sqlite3.connect(path) as db:
                self.assertEqual(db.execute('select volume from work_cycle').fetchone()[0],10)
                self.assertEqual(db.execute('select count(*) from work_receipt').fetchone()[0],0)
