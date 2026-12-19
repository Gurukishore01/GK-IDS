from flask import Flask, render_template, request, redirect, url_for, session, Response, abort
from werkzeug.security import generate_password_hash, check_password_hash
import sqlite3, time, secrets, csv, io
from pathlib import Path
from contextlib import contextmanager

WINDOW, LIMIT, LOCK = 60, 5, 300
app = Flask(__name__)
app.secret_key = secrets.token_hex(32)
app.config['DATABASE'] = str(Path(__file__).parent / 'database' / 'gk.sqlite')

@contextmanager
def db():
    c = sqlite3.connect(app.config['DATABASE'], timeout=10)
    c.row_factory = sqlite3.Row
    try:
        yield c
        c.commit()
    except Exception:
        c.rollback()
        raise
    finally:
        c.close()
def init():
    Path(app.config['DATABASE']).parent.mkdir(parents=True, exist_ok=True)
    with db() as c:
        c.executescript('''CREATE TABLE IF NOT EXISTS users(name TEXT PRIMARY KEY, password TEXT, locked REAL DEFAULT 0, reset REAL DEFAULT 0);
        CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY, ts REAL, name TEXT, ip TEXT, result TEXT, simulated INTEGER);
        CREATE TABLE IF NOT EXISTS alerts(id INTEGER PRIMARY KEY, ts REAL, name TEXT, ip TEXT, failures INTEGER, simulated INTEGER);''')
        for name in ('demo','lab'):
            if not c.execute('SELECT 1 FROM users WHERE name=?',(name,)).fetchone():
                c.execute('INSERT INTO users(name,password) VALUES (?,?)',(name,generate_password_hash('GK-demo-2026')))

def attempt(name,password,ip,simulated=0,now=None):
    now = time.time() if now is None else now
    with db() as c:
        c.execute('BEGIN IMMEDIATE')
        u=c.execute('SELECT * FROM users WHERE name=?',(name,)).fetchone()
        if u and u['locked']>now: result='LOCKED'
        elif u and check_password_hash(u['password'],password):
            result='SUCCESS'; c.execute('UPDATE users SET reset=?,locked=0 WHERE name=?',(now,name))
        else:
            result='FAILED'
            if u:
                count=c.execute("SELECT count(*) FROM events WHERE name=? AND result='FAILED' AND ts>=? AND ts>?",(name,now-WINDOW,u['reset'])).fetchone()[0]+1
                if count>=LIMIT:
                    c.execute('UPDATE users SET locked=?,reset=? WHERE name=?',(now+LOCK,now,name))
                    c.execute('INSERT INTO alerts(ts,name,ip,failures,simulated) VALUES(?,?,?,?,?)',(now,name,ip,count,simulated))
        c.execute('INSERT INTO events(ts,name,ip,result,simulated) VALUES(?,?,?,?,?)',(now,name,ip,result,simulated))
    return result

@app.before_request
def local_only():
    if request.remote_addr not in ('127.0.0.1','::1'): abort(403)
    if 'csrf' not in session: session['csrf']=secrets.token_hex(24)
    if request.method=='POST' and not secrets.compare_digest(request.form.get('csrf',''),session['csrf']): abort(400)

@app.template_filter('stamp')
def stamp(v): return time.strftime('%Y-%m-%d %H:%M:%S',time.localtime(v))

@app.route('/')
def overview():
    with db() as c:
        counts={r['result']:r['n'] for r in c.execute('SELECT result,count(*) n FROM events GROUP BY result')}
        alerts=c.execute('SELECT * FROM alerts ORDER BY id DESC LIMIT 8').fetchall()
        total=c.execute('SELECT count(*) FROM alerts').fetchone()[0]
        locked=c.execute('SELECT count(*) FROM users WHERE locked>?',(time.time(),)).fetchone()[0]
        now=time.time(); buckets=[]
        for i in range(11,-1,-1):
            end=now-i*300; start=end-300
            vals={r['result']:r['n'] for r in c.execute('SELECT result,count(*) n FROM events WHERE ts>? AND ts<=? GROUP BY result',(start,end))}
            buckets.append((time.strftime('%H:%M',time.localtime(start)),vals.get('SUCCESS',0),vals.get('FAILED',0),vals.get('LOCKED',0)))
    return render_template('overview.html',counts=counts,alerts=alerts,total=total,locked=locked,buckets=buckets,peak=max(1,max(sum(b[1:]) for b in buckets)))

@app.route('/login',methods=['GET','POST'])
def login():
    result=None
    if request.method=='POST': result=attempt(request.form.get('name','')[:80],request.form.get('password','')[:256],request.remote_addr)
    return render_template('login.html',result=result)

@app.route('/logs')
def logs():
    q=request.args.get('q','')[:80]; status=request.args.get('status','')
    with db() as c: rows=c.execute('SELECT * FROM events WHERE (name LIKE ? OR ip LIKE ?) AND (?=\'\' OR result=?) ORDER BY id DESC LIMIT 500',('%'+q+'%','%'+q+'%',status,status)).fetchall()
    return render_template('logs.html',rows=rows,q=q,status=status)

@app.route('/alerts')
def alerts():
    with db() as c: rows=c.execute('SELECT alerts.*,users.locked FROM alerts JOIN users USING(name) ORDER BY id DESC').fetchall()
    return render_template('alerts.html',rows=rows,now=time.time())

@app.route('/lab',methods=['GET','POST'])
def lab():
    outcome=None
    if request.method=='POST':
        scenario=request.form.get('scenario'); expected={'success':['SUCCESS'],'failure':['FAILED'],'brute':['FAILED']*5+['LOCKED']}.get(scenario)
        if expected is None: abort(400)
        with db() as c: c.execute('UPDATE users SET locked=0,reset=? WHERE name=\'lab\'',(time.time(),))
        actual=[attempt('lab','GK-demo-2026' if r in ('SUCCESS','LOCKED') else 'wrong','127.0.0.1',1) for r in expected]
        outcome=(expected,actual,expected==actual)
    return render_template('lab.html',outcome=outcome)

@app.route('/export')
def export():
    with db() as c: rows=c.execute('SELECT * FROM events ORDER BY id DESC').fetchall()
    f=io.StringIO(); w=csv.writer(f); w.writerow(['id','timestamp','username','ip','result','simulated'])
    for r in rows:
        name=r['name']; name="'"+name if name.startswith(('=','+','-','@','\t','\r','\n')) else name
        w.writerow([r['id'],stamp(r['ts']),name,r['ip'],r['result'],r['simulated']])
    return Response(f.getvalue(),mimetype='text/csv',headers={'Content-Disposition':'attachment; filename=gk-events.csv'})

if __name__=='__main__':
    init(); app.run(host='127.0.0.1',port=5000,debug=False)
