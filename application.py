"""Campus Canopy UTMS for Render + Neon (Flask and hosted PostgreSQL)."""
from __future__ import annotations
import hashlib, hmac, html, os, secrets
from datetime import date
from functools import wraps
from flask import Flask, abort, flash, redirect, render_template_string, request, session, url_for
import psycopg
from psycopg.rows import dict_row

app=Flask(__name__,static_folder='static',static_url_path='/static')
app.secret_key=os.environ.get('SECRET_KEY','')
if not app.secret_key: raise RuntimeError('Set SECRET_KEY in the Render environment variables before starting the app.')
app.config.update(SESSION_COOKIE_HTTPONLY=True,SESSION_COOKIE_SECURE=True,SESSION_COOKIE_SAMESITE='Lax',PERMANENT_SESSION_LIFETIME=28800)

def db():
    url=os.environ.get('DATABASE_URL','')
    if not url: raise RuntimeError('DATABASE_URL is missing. Add your Neon PostgreSQL connection string to Render environment variables.')
    return psycopg.connect(url,row_factory=dict_row,connect_timeout=15)

def ready():
    with db() as c:return c.execute("SELECT to_regclass('public.users') AS table_name").fetchone()['table_name'] is not None

def pw_hash(password):
    salt=secrets.token_bytes(16);digest=hashlib.pbkdf2_hmac('sha256',password.encode(),salt,310_000)
    return 'pbkdf2$310000$'+salt.hex()+'$'+digest.hex()
def pw_check(password,saved):
    try:
        _,rounds,salt,digest=saved.split('$');test=hashlib.pbkdf2_hmac('sha256',password.encode(),bytes.fromhex(salt),int(rounds)).hex();return hmac.compare_digest(test,digest)
    except Exception:return False

def init_db(name,email,password):
    with db() as c:
        c.execute("CREATE TABLE IF NOT EXISTS users(id BIGSERIAL PRIMARY KEY,name VARCHAR(100) NOT NULL,email VARCHAR(254) NOT NULL UNIQUE,password_hash TEXT NOT NULL,role VARCHAR(12) NOT NULL CHECK(role IN ('admin','staff','viewer')),created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP)")
        c.execute("CREATE TABLE IF NOT EXISTS trees(id BIGSERIAL PRIMARY KEY,common_name VARCHAR(100) NOT NULL,species VARCHAR(120) NOT NULL,location VARCHAR(160) NOT NULL,planted_date DATE,height_m DOUBLE PRECISION CHECK(height_m IS NULL OR (height_m>=0 AND height_m<=200)),condition VARCHAR(12) NOT NULL CHECK(condition IN ('excellent','good','fair','poor')),notes TEXT NOT NULL DEFAULT '',created_by BIGINT NOT NULL REFERENCES users(id),updated_by BIGINT NOT NULL REFERENCES users(id),created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP)")
        c.execute('CREATE INDEX IF NOT EXISTS idx_trees_name ON trees(common_name)');c.execute('CREATE INDEX IF NOT EXISTS idx_trees_species ON trees(species)');c.execute('CREATE INDEX IF NOT EXISTS idx_trees_location ON trees(location)');c.execute('CREATE INDEX IF NOT EXISTS idx_trees_condition ON trees(condition)')
        user=c.execute('SELECT id FROM users LIMIT 1').fetchone()
        if user is None:
            uid=c.execute('INSERT INTO users(name,email,password_hash,role) VALUES(%s,%s,%s,%s) RETURNING id',(name,email,pw_hash(password),'admin')).fetchone()['id']
            samples=[('Campus Rain Tree','Samanea saman','Central lawn · beside the library','1998-05-12',14.2,'excellent','Wide canopy provides shade across the central lawn.'),('Old Temple Tree','Plumeria rubra','Engineering block · east entrance','2008-09-03',5.6,'good','Flowering tree near the main entrance.'),('Golden Shower','Cassia fistula','North walkway · Garden 2','2016-02-18',7.1,'fair','Inspect lower branches during next maintenance round.'),('Ceylon Ironwood','Mesua ferrea','Science faculty · courtyard','2012-11-20',8.3,'good','Native species. Keep planting bed clear.'),('Mango Tree','Mangifera indica','Student centre · south garden','2004-06-15',9.7,'poor','Check trunk and schedule an arborist assessment.'),('Indian Almond','Terminalia catappa','Sports ground · west boundary','2019-07-01',6.4,'excellent','Healthy new growth observed this semester.')]
            for item in samples:
                c.execute('INSERT INTO trees(common_name,species,location,planted_date,height_m,condition,notes,created_by,updated_by) VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s)',(*item[:3],date.fromisoformat(item[3]),*item[4:],uid,uid))

def csrf():
    if 'csrf' not in session:session['csrf']=secrets.token_urlsafe(32)
    return session['csrf']
@app.before_request
def check_csrf():
    if request.method=='POST' and (not session.get('csrf') or not hmac.compare_digest(request.form.get('csrf',''),session['csrf'])):abort(400,'Invalid form token. Refresh and try again.')
def auth(fn):
    @wraps(fn)
    def run(*args,**kwargs):
        if not session.get('user'):return redirect(url_for('login'))
        return fn(*args,**kwargs)
    return run
def roles(*allowed):
    def deco(fn):
        @wraps(fn)
        def run(*args,**kwargs):
            if session.get('user',{}).get('role') not in allowed:abort(403)
            return fn(*args,**kwargs)
        return run
    return deco

SHELL='''<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="theme-color" content="#153c32"><title>{{ title }} · UTMS</title><link rel="stylesheet" href="{{ url_for('static',filename='style.css') }}"></head><body>{% if user %}<div class="app-shell"><aside class="sidebar"><a class="brand" href="{{ url_for('home') }}"><span class="brand-mark">UT</span><span>Campus Canopy<small>Tree Management System</small></span></a><div class="side-label">WORKSPACE</div><nav><a class="nav-link {{ 'active' if active=='dashboard' else '' }}" href="{{ url_for('home') }}"><span class="nav-icon">⌂</span>Overview</a><a class="nav-link {{ 'active' if active in ('trees','tree','new') else '' }}" href="{{ url_for('trees') }}"><span class="nav-icon">♧</span>Tree register</a>{% if user.role=='admin' %}<a class="nav-link {{ 'active' if active=='users' else '' }}" href="{{ url_for('users') }}"><span class="nav-icon">♙</span>User accounts</a>{% endif %}</nav><div class="side-grow"></div><div class="profile"><div class="avatar">{{ user.name[:1]|upper }}</div><div class="profile-info"><strong>{{ user.name }}</strong><small>{{ user.role|title }}</small></div><form method="post" action="{{ url_for('logout') }}"><input type="hidden" name="csrf" value="{{ csrf_token }}"><button class="icon-button" title="Sign out">↗</button></form></div></aside><main class="main"><header class="topbar"><div><div class="breadcrumb">CAMPUS OPERATIONS <span>/</span> {{ title|upper }}</div><h1>{{ title }}</h1></div><div class="top-actions"><span class="live-dot">Hosted workspace</span>{% if user.role in ('admin','staff') and active in ('dashboard','trees') %}<a class="button primary" href="{{ url_for('new_tree') }}">＋ Add tree</a>{% endif %}</div></header>{% with messages=get_flashed_messages(with_categories=true) %}{% for kind,msg in messages %}<div class="notice {{ kind }}">{{ msg }}</div>{% endfor %}{% endwith %}{{ body|safe }}<footer class="app-footer"><span>Campus Canopy · University Tree Management System</span><span>Growing a greener campus, one record at a time ✳</span></footer></main></div>{% else %}{{ body|safe }}{% endif %}</body></html>'''
def page(title,body,active=''):
    return render_template_string(SHELL,title=title,body=body,active=active,user=session.get('user'),csrf_token=csrf())
def badge(cond):
    n={'excellent':'Excellent','good':'Good','fair':'Fair','poor':'Needs attention'}.get(cond,cond)
    return f'<span class="badge {html.escape(cond)}">{html.escape(n)}</span>'

@app.route('/setup',methods=['GET','POST'])
def setup():
    if ready():return redirect(url_for('login'))
    if request.method=='POST':
        name=request.form.get('name','').strip();email=request.form.get('email','').strip().lower();password=request.form.get('password','')
        if not name or '@' not in email or len(password)<10 or password!=request.form.get('confirm'):
            flash('Enter a name and valid email. Passwords must match and contain at least 10 characters.','error')
        else:
            try:
                init_db(name,email,password);session.clear();session.permanent=True;session['user']={'id':1,'name':name,'email':email,'role':'admin'};csrf();return redirect(url_for('home'))
            except Exception:flash('Setup failed. Check the database connection, then try again.','error')
    form='''<main class="setup-wrap"><section class="setup-card"><a class="brand"><span class="brand-mark">UT</span><span>Campus Canopy<small>Tree Management System</small></span></a><div class="login-intro"><div class="eyebrow">FIRST-TIME SETUP</div><h1>Make this space yours.</h1><p>Create an administrator account for your hosted campus tree register.</p></div>{% with messages=get_flashed_messages(with_categories=true) %}{% for kind,msg in messages %}<div class="notice {{ kind }}">{{ msg }}</div>{% endfor %}{% endwith %}<form method="post"><input type="hidden" name="csrf" value="{{ token }}"><label>Administrator name<input name="name" maxlength="100" required></label><label>Email address<input name="email" type="email" required></label><label>Password<input name="password" type="password" minlength="10" required><small>At least 10 characters.</small></label><label>Confirm password<input name="confirm" type="password" minlength="10" required></label><button class="button primary full">Create administrator and open UTMS →</button></form><div class="setup-note">Your records are stored in the hosted PostgreSQL database.</div></section></main>'''
    return page('First-time setup',render_template_string(form,token=csrf()))

LOGIN='''<main class="login-wrap"><section class="login-card"><a class="brand"><span class="brand-mark">UT</span><span>Campus Canopy<small>Tree Management System</small></span></a><div class="login-intro"><div class="eyebrow">UNIVERSITY OPERATIONS</div><h1>Welcome back.</h1><p>Sign in to care for the trees across your campus.</p></div>{% with messages=get_flashed_messages(with_categories=true) %}{% for kind,msg in messages %}<div class="notice {{ kind }}">{{ msg }}</div>{% endfor %}{% endwith %}<form method="post"><input type="hidden" name="csrf" value="{{ token }}"><label>Email address<input type="email" name="email" required></label><label>Password<input type="password" name="password" required></label><button class="button primary full">Sign in →</button></form><p class="login-foot">Campus Canopy · Hosted workspace</p></section><aside class="login-art"><div class="art-top">FIELD NOTES <span>01 / LIVING CAMPUS</span></div><div class="tree-art"><div class="sun"></div><div class="tree-shape">✳</div><div class="trunk"></div><div class="ground"></div></div><div class="art-copy"><div class="eyebrow">GROW WITH CARE</div><h2>A healthier<br>campus starts here.</h2><p>Record, monitor, and protect the trees that make our university a better place to learn.</p></div><div class="art-bottom">UNIVERSITY ESTATE · GREEN SPACES</div></aside></main>'''
@app.route('/login',methods=['GET','POST'])
def login():
    if not ready():return redirect(url_for('setup'))
    if request.method=='POST':
        with db() as c:u=c.execute('SELECT * FROM users WHERE email=%s',(request.form.get('email','').strip().lower(),)).fetchone()
        if u and pw_check(request.form.get('password',''),u['password_hash']):session.clear();session.permanent=True;session['user']={'id':u['id'],'name':u['name'],'email':u['email'],'role':u['role']};csrf();return redirect(url_for('home'))
        flash('Email or password was not recognised.','error')
    return page('Sign in',render_template_string(LOGIN,token=csrf()))

@app.post('/logout')
@auth
def logout():session.clear();return redirect(url_for('login'))

@app.get('/')
@auth
def home():
    with db() as c:
        total=c.execute('SELECT COUNT(*) n FROM trees').fetchone()['n'];species=c.execute('SELECT COUNT(DISTINCT species) n FROM trees').fetchone()['n'];attention=c.execute("SELECT COUNT(*) n FROM trees WHERE condition IN ('fair','poor')").fetchone()['n'];recent=c.execute('SELECT * FROM trees ORDER BY updated_at DESC,id DESC LIMIT 5').fetchall();counts={r['condition']:r['n'] for r in c.execute('SELECT condition,COUNT(*) n FROM trees GROUP BY condition')}
    bars=''.join(f'<div class="health-row"><span class="health-dot {k}"></span><span class="health-name">{label}</span><div class="bar"><i class="{k}" style="width:{round(counts.get(k,0)*100/total) if total else 0}%"></i></div><span class="health-count">{counts.get(k,0)}</span></div>' for k,label in [('excellent','Excellent'),('good','Good'),('fair','Fair'),('poor','Needs attention')])
    rows=''.join(f'<tr><td><a class="tree-name" href="{url_for("tree",tree_id=t["id"])}"><span class="mini-tree">♧</span>{html.escape(t["common_name"])}</a></td><td>{html.escape(t["location"])}</td><td>{html.escape(t["species"])}</td><td>{badge(t["condition"])}</td><td>{html.escape(str(t["updated_at"]))[:10]}</td><td><a class="row-arrow" href="{url_for("tree",tree_id=t["id"])}">→</a></td></tr>' for t in recent)
    body=f'''<section class="welcome-row"><div><div class="eyebrow">YOUR CAMPUS, IN VIEW</div><h2>Welcome, {html.escape(session['user']['name'].split()[0])} ✳</h2><p>Here’s the latest snapshot of your campus tree collection.</p></div></section><section class="stats-grid"><article class="stat-card forest"><div class="stat-head">TREES RECORDED</div><div class="stat-value">{total}</div><div class="stat-note">Across your campus register</div></article><article class="stat-card"><div class="stat-head">SPECIES DIVERSITY</div><div class="stat-value">{species}</div><div class="stat-note">Unique species identified</div></article><article class="stat-card"><div class="stat-head">NEEDS ATTENTION</div><div class="stat-value">{attention}</div><div class="stat-note">Fair or poor condition</div></article></section><section class="dashboard-grid"><article class="panel health-panel"><div class="panel-head"><div><div class="eyebrow">COLLECTION HEALTH</div><h3>Tree condition</h3></div><a class="text-link" href="{url_for('trees')}">View register →</a></div><div class="health-list">{bars}</div></article><article class="panel note-panel"><div class="eyebrow">A NOTE FOR YOUR TEAM</div><h3>Care begins<br>with good records.</h3><p>Keep species, location, and condition current to help your team plan maintenance.</p><a href="{url_for('trees')}" class="button outline">Open tree register →</a></article></section><section class="panel recent-panel"><div class="panel-head"><div><div class="eyebrow">RECENTLY UPDATED</div><h3>Latest tree records</h3></div><a class="text-link" href="{url_for('trees')}">All records →</a></div><div class="table-wrap"><table><thead><tr><th>TREE</th><th>LOCATION</th><th>SPECIES</th><th>CONDITION</th><th>UPDATED</th><th></th></tr></thead><tbody>{rows}</tbody></table></div></section>'''
    return page('Overview',body,'dashboard')

@app.get('/trees')
@auth
def trees():
    q=request.args.get('q','').strip();condition=request.args.get('condition','');where=[];args=[]
    if q:where.append('(common_name ILIKE %s OR species ILIKE %s OR location ILIKE %s)');args.extend([f'%{q}%']*3)
    if condition in ('excellent','good','fair','poor'):where.append('condition=%s');args.append(condition)
    clause=' WHERE '+' AND '.join(where) if where else ''
    with db() as c:count=c.execute('SELECT COUNT(*) n FROM trees'+clause,args).fetchone()['n'];records=c.execute('SELECT * FROM trees'+clause+' ORDER BY common_name',args).fetchall()
    rows=''.join(f'<tr><td><a class="tree-name" href="{url_for("tree",tree_id=t["id"])}"><span class="mini-tree">♧</span>{html.escape(t["common_name"])}</a></td><td>{html.escape(t["location"])}</td><td>{html.escape(t["species"])}</td><td>{badge(t["condition"])}</td><td>{html.escape(str(t["height_m"]) if t["height_m"] is not None else "—")}{" m" if t["height_m"] is not None else ""}</td><td>{html.escape(str(t["planted_date"]) if t["planted_date"] else "—")}</td><td><a class="row-arrow" href="{url_for("tree",tree_id=t["id"])}">→</a></td></tr>' for t in records)
    body=f'''<section class="list-intro"><p>Browse, search, and maintain the university tree collection.</p><div class="list-count"><strong>{count}</strong> records</div></section><section class="panel register-panel"><form class="filter-bar" method="get"><label class="search-box"><span>⌕</span><input name="q" value="{html.escape(q,quote=True)}" placeholder="Search name, species, or location..."></label><select name="condition"><option value="">All conditions</option>{''.join(f'<option value="{x}" {"selected" if condition==x else ""}>{n}</option>' for x,n in [('excellent','Excellent'),('good','Good'),('fair','Fair'),('poor','Needs attention')])}</select><button class="button outline">Filter</button></form><div class="table-wrap"><table><thead><tr><th>TREE</th><th>LOCATION</th><th>SPECIES</th><th>CONDITION</th><th>HEIGHT</th><th>PLANTED</th><th></th></tr></thead><tbody>{rows}</tbody></table></div></section>'''
    return page('Tree register',body,'trees')

TREE_FORM='''<a class="back-link" href="{{ url_for('trees') }}">← Back to tree register</a><section class="panel form-panel"><div class="form-intro"><span class="form-leaf">♧</span><div><div class="eyebrow">TREE REGISTER</div><h2>{{ 'Update tree record' if tree else 'Add a tree' }}</h2><p>Record details that help your campus team care for this tree.</p></div></div><form method="post" action="{{ url_for('save_tree') }}"><input type="hidden" name="csrf" value="{{ csrf_token }}"><input type="hidden" name="id" value="{{ tree.id if tree else '' }}"><div class="form-grid"><label>Common name <em>Required</em><input name="common_name" maxlength="100" required value="{{ tree.common_name if tree else '' }}"></label><label>Species <em>Required</em><input name="species" maxlength="120" required value="{{ tree.species if tree else '' }}"></label><label>Location <em>Required</em><input name="location" maxlength="160" required value="{{ tree.location if tree else '' }}"></label><label>Condition<select name="condition">{% for v,n in [('excellent','Excellent'),('good','Good'),('fair','Fair'),('poor','Needs attention')] %}<option value="{{ v }}" {{ 'selected' if tree and tree.condition==v else ('selected' if not tree and v=='good' else '') }}>{{ n }}</option>{% endfor %}</select></label><label>Planting date<input type="date" name="planted_date" value="{{ tree.planted_date if tree and tree.planted_date else '' }}"></label><label>Height in metres<input type="number" name="height_m" min="0" max="200" step="0.1" value="{{ tree.height_m if tree and tree.height_m is not none else '' }}"></label><label class="span-two">Care notes<textarea name="notes" rows="4" maxlength="2000">{{ tree.notes if tree else '' }}</textarea></label></div><div class="form-actions"><span>Required fields are marked above.</span><div><a href="{{ url_for('trees') }}" class="button text-button">Cancel</a><button class="button primary">Save record →</button></div></div></form>{% if tree %}<form class="delete-row" method="post" action="{{ url_for('delete_tree') }}" onsubmit="return confirm('Delete this tree record?')"><input type="hidden" name="csrf" value="{{ csrf_token }}"><input type="hidden" name="id" value="{{ tree.id }}"><button class="danger-link">Delete this record</button></form>{% endif %}</section>'''
@app.get('/trees/new')
@auth
@roles('admin','staff')
def new_tree():return page('Add a tree',render_template_string(TREE_FORM,tree=None,csrf_token=csrf()),'new')
@app.get('/trees/<int:tree_id>')
@auth
def tree(tree_id):
    with db() as c:t=c.execute('SELECT * FROM trees WHERE id=%s',(tree_id,)).fetchone()
    if not t:abort(404)
    if session['user']['role'] in ('admin','staff'):return page('Tree details',render_template_string(TREE_FORM,tree=t,csrf_token=csrf()),'tree')
    body=f'''<a class="back-link" href="{url_for('trees')}">← Back to tree register</a><section class="panel detail-card"><div class="detail-hero"><span class="detail-leaf">♧</span>{badge(t['condition'])}<h2>{html.escape(t['common_name'])}</h2><p>{html.escape(t['species'])}</p></div><div class="detail-grid"><div><span>LOCATION</span><strong>{html.escape(t['location'])}</strong></div><div><span>HEIGHT</span><strong>{html.escape(str(t['height_m']) if t['height_m'] is not None else 'Not recorded')}</strong></div><div><span>PLANTED</span><strong>{html.escape(str(t['planted_date']) if t['planted_date'] else 'Not recorded')}</strong></div></div><div class="detail-notes"><div class="eyebrow">CARE NOTES</div><p>{html.escape(t['notes'] or 'No care notes have been added.')}</p></div></section>'''
    return page('Tree details',body,'tree')

@app.post('/trees/save')
@auth
@roles('admin','staff')
def save_tree():
    f=request.form;tree_id=int(f.get('id') or 0);name=f.get('common_name','').strip();species=f.get('species','').strip();location=f.get('location','').strip();condition=f.get('condition','good');notes=f.get('notes','').strip()
    try:planted=date.fromisoformat(f['planted_date']) if f.get('planted_date') else None
    except ValueError:flash('Enter a valid planting date.','error');return redirect(url_for('tree',tree_id=tree_id) if tree_id else url_for('new_tree'))
    try:height=float(f['height_m']) if f.get('height_m') else None
    except ValueError:height=-1
    if not name or not species or not location or condition not in ('excellent','good','fair','poor') or (height is not None and not 0<=height<=200):flash('Check the required fields and height value.','error');return redirect(url_for('tree',tree_id=tree_id) if tree_id else url_for('new_tree'))
    with db() as c:
        vals=(name,species,location,planted,height,condition,notes,session['user']['id'])
        if tree_id:c.execute('UPDATE trees SET common_name=%s,species=%s,location=%s,planted_date=%s,height_m=%s,condition=%s,notes=%s,updated_by=%s,updated_at=CURRENT_TIMESTAMP WHERE id=%s',(*vals,tree_id))
        else:c.execute('INSERT INTO trees(common_name,species,location,planted_date,height_m,condition,notes,created_by,updated_by) VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s)',(*vals[:7],session['user']['id'],session['user']['id']))
    flash('Tree record saved.','success');return redirect(url_for('trees'))
@app.post('/trees/delete')
@auth
@roles('admin','staff')
def delete_tree():
    with db() as c:c.execute('DELETE FROM trees WHERE id=%s',(request.form.get('id','0'),))
    flash('Tree record deleted.','success');return redirect(url_for('trees'))

@app.route('/users',methods=['GET','POST'])
@auth
@roles('admin')
def users():
    if request.method=='POST':
        name=request.form.get('name','').strip();email=request.form.get('email','').strip().lower();password=request.form.get('password','');role=request.form.get('role','viewer')
        if not name or '@' not in email or len(password)<10 or role not in ('admin','staff','viewer'):flash('Enter a name, email, valid role, and password with at least 10 characters.','error')
        else:
            try:
                with db() as c:c.execute('INSERT INTO users(name,email,password_hash,role) VALUES(%s,%s,%s,%s)',(name,email,pw_hash(password),role))
                flash('Account created. Share login details privately.','success')
            except psycopg.errors.UniqueViolation:flash('That email address is already in use.','error')
        return redirect(url_for('users'))
    with db() as c:accounts=c.execute('SELECT name,email,role,created_at FROM users ORDER BY name').fetchall()
    trs=''.join(f'<tr><td>{html.escape(u["name"])}</td><td>{html.escape(u["email"])}</td><td>{html.escape(u["role"].title())}</td><td>{html.escape(str(u["created_at"])[:10])}</td></tr>' for u in accounts)
    body=f'''<section class="list-intro"><p>Manage who can access the campus tree register.</p><div class="list-count"><strong>{len(accounts)}</strong> accounts</div></section><section class="panel users-layout"><div class="user-list"><div class="panel-head"><h3>Team accounts</h3></div><div class="table-wrap"><table><thead><tr><th>NAME</th><th>EMAIL</th><th>ROLE</th><th>CREATED</th></tr></thead><tbody>{trs}</tbody></table></div></div><aside class="add-user"><div class="eyebrow">INVITE A TEAMMATE</div><h3>Create account</h3><form method="post"><input type="hidden" name="csrf" value="{html.escape(csrf(),quote=True)}"><label>Full name<input name="name" required></label><label>Email address<input name="email" type="email" required></label><label>Role<select name="role"><option value="staff">Staff</option><option value="viewer">Viewer</option><option value="admin">Administrator</option></select></label><label>Password<input name="password" type="password" minlength="10" required></label><button class="button primary full">Create account →</button></form></aside></section>'''
    return page('User accounts',body,'users')

@app.errorhandler(403)
def forbidden(_):return page('Access denied','<section class="panel"><div class="empty-state"><strong>Access denied</strong><p>Your account does not have permission to do that.</p></div></section>'),403

@app.get('/health')
def health():return {'status':'ok','database':'connected' if ready() else 'not-initialized'}
