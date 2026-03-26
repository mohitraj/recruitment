from flask import Flask, render_template, request, redirect, url_for, session, flash, g
import sqlite3
import os
from datetime import datetime
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.secret_key = 'recruitment_secret_key_2024'
DATABASE = 'recruitment.db'

def get_db():
    db = getattr(g, '_database', None)
    if db is None:
        db = g._database = sqlite3.connect(DATABASE)
        db.row_factory = sqlite3.Row
    return db

@app.teardown_appcontext
def close_connection(exception):
    db = getattr(g, '_database', None)
    if db is not None:
        db.close()

def init_db():
    with app.app_context():
        db = get_db()
        db.executescript('''
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password TEXT NOT NULL,
                role TEXT NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE IF NOT EXISTS profiles (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER UNIQUE NOT NULL,
                full_name TEXT,
                email TEXT,
                phone TEXT,
                location TEXT,
                bio TEXT,
                skills TEXT,
                experience TEXT,
                education TEXT,
                linkedin TEXT,
                portfolio TEXT,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (user_id) REFERENCES users(id)
            );
            CREATE TABLE IF NOT EXISTS jobs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                poster_id INTEGER NOT NULL,
                title TEXT NOT NULL,
                company TEXT NOT NULL,
                location TEXT NOT NULL,
                job_type TEXT NOT NULL,
                salary TEXT,
                description TEXT NOT NULL,
                requirements TEXT,
                benefits TEXT,
                deadline TEXT,
                is_active INTEGER DEFAULT 1,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (poster_id) REFERENCES users(id)
            );
            CREATE TABLE IF NOT EXISTS applications (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                job_id INTEGER NOT NULL,
                applicant_id INTEGER NOT NULL,
                cover_letter TEXT,
                status TEXT DEFAULT 'pending',
                applied_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (job_id) REFERENCES jobs(id),
                FOREIGN KEY (applicant_id) REFERENCES users(id),
                UNIQUE(job_id, applicant_id)
            );
        ''')
        db.commit()

def login_required(f):
    from functools import wraps
    @wraps(f)
    def decorated(*args, **kwargs):
        if 'user_id' not in session:
            flash('Please login to continue.', 'warning')
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated

def role_required(role):
    from functools import wraps
    def decorator(f):
        @wraps(f)
        def decorated(*args, **kwargs):
            if session.get('role') != role:
                flash('Access denied.', 'danger')
                return redirect(url_for('dashboard'))
            return f(*args, **kwargs)
        return decorated
    return decorator

def admin_required(f):
    from functools import wraps
    @wraps(f)
    def decorated(*args, **kwargs):
        if 'user_id' not in session:
            flash('Please login to continue.', 'warning')
            return redirect(url_for('login'))
        if session.get('role') != 'admin':
            flash('Admin access required.', 'danger')
            return redirect(url_for('dashboard'))
        return f(*args, **kwargs)
    return decorated

# ─── AUTH ────────────────────────────────────────────────────────────────────

@app.route('/')
def index():
    db = get_db()
    jobs = db.execute('''
        SELECT j.*, u.username as poster_name,
               (SELECT COUNT(*) FROM applications a WHERE a.job_id = j.id) as app_count
        FROM jobs j JOIN users u ON j.poster_id = u.id
        WHERE j.is_active = 1 ORDER BY j.created_at DESC LIMIT 6
    ''').fetchall()
    total_jobs = db.execute('SELECT COUNT(*) FROM jobs WHERE is_active=1').fetchone()[0]
    total_seekers = db.execute("SELECT COUNT(*) FROM users WHERE role='seeker'").fetchone()[0]
    total_companies = db.execute("SELECT COUNT(DISTINCT company) FROM jobs").fetchone()[0]
    return render_template('index.html', jobs=jobs, total_jobs=total_jobs,
                           total_seekers=total_seekers, total_companies=total_companies)

@app.route('/signup', methods=['GET', 'POST'])
def signup():
    if request.method == 'POST':
        username = request.form['username'].strip()
        password = request.form['password']
        role = request.form['role']
        if not username or not password:
            flash('All fields required.', 'danger')
            return redirect(url_for('signup'))
        db = get_db()
        existing = db.execute('SELECT id FROM users WHERE username=?', (username,)).fetchone()
        if existing:
            flash('Username already taken.', 'danger')
            return redirect(url_for('signup'))
        hashed = generate_password_hash(password)
        db.execute('INSERT INTO users (username, password, role) VALUES (?,?,?)', (username, hashed, role))
        db.commit()
        flash('Account created! Please login.', 'success')
        return redirect(url_for('login'))
    return render_template('signup.html')

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form['username'].strip()
        password = request.form['password']
        db = get_db()
        user = db.execute('SELECT * FROM users WHERE username=?', (username,)).fetchone()
        if user and check_password_hash(user['password'], password):
            session['user_id'] = user['id']
            session['username'] = user['username']
            session['role'] = user['role']
            flash(f'Welcome back, {username}!', 'success')
            return redirect(url_for('dashboard'))
        flash('Invalid credentials.', 'danger')
    return render_template('login.html')

@app.route('/logout')
def logout():
    session.clear()
    flash('Logged out successfully.', 'info')
    return redirect(url_for('index'))

# ─── DASHBOARD ───────────────────────────────────────────────────────────────

@app.route('/dashboard')
@login_required
def dashboard():
    if session['role'] == 'admin':
        return redirect(url_for('admin_dashboard'))
    db = get_db()
    if session['role'] == 'seeker':
        profile = db.execute('SELECT * FROM profiles WHERE user_id=?', (session['user_id'],)).fetchone()
        applications = db.execute('''
            SELECT a.*, j.title, j.company, j.location, j.job_type
            FROM applications a JOIN jobs j ON a.job_id = j.id
            WHERE a.applicant_id=? ORDER BY a.applied_at DESC
        ''', (session['user_id'],)).fetchall()
        return render_template('dashboard_seeker.html', profile=profile, applications=applications)
    else:
        jobs = db.execute('''
            SELECT j.*, (SELECT COUNT(*) FROM applications a WHERE a.job_id=j.id) as app_count
            FROM jobs j WHERE j.poster_id=? ORDER BY j.created_at DESC
        ''', (session['user_id'],)).fetchall()
        total_apps = db.execute('''
            SELECT COUNT(*) FROM applications a JOIN jobs j ON a.job_id=j.id WHERE j.poster_id=?
        ''', (session['user_id'],)).fetchone()[0]
        return render_template('dashboard_poster.html', jobs=jobs, total_apps=total_apps)

# ─── PROFILE ─────────────────────────────────────────────────────────────────

@app.route('/profile', methods=['GET', 'POST'])
@login_required
@role_required('seeker')
def profile():
    db = get_db()
    if request.method == 'POST':
        data = (
            request.form.get('full_name'), request.form.get('email'),
            request.form.get('phone'), request.form.get('location'),
            request.form.get('bio'), request.form.get('skills'),
            request.form.get('experience'), request.form.get('education'),
            request.form.get('linkedin'), request.form.get('portfolio'),
            session['user_id']
        )
        existing = db.execute('SELECT id FROM profiles WHERE user_id=?', (session['user_id'],)).fetchone()
        if existing:
            db.execute('''UPDATE profiles SET full_name=?,email=?,phone=?,location=?,bio=?,
                skills=?,experience=?,education=?,linkedin=?,portfolio=?,updated_at=CURRENT_TIMESTAMP
                WHERE user_id=?''', data)
        else:
            db.execute('''INSERT INTO profiles (full_name,email,phone,location,bio,skills,
                experience,education,linkedin,portfolio,user_id) VALUES (?,?,?,?,?,?,?,?,?,?,?)''', data)
        db.commit()
        flash('Profile updated successfully!', 'success')
        return redirect(url_for('profile'))
    prof = db.execute('SELECT * FROM profiles WHERE user_id=?', (session['user_id'],)).fetchone()
    return render_template('profile.html', profile=prof)

@app.route('/profile/view/<int:user_id>')
@login_required
def view_profile(user_id):
    db = get_db()
    user = db.execute('SELECT * FROM users WHERE id=?', (user_id,)).fetchone()
    prof = db.execute('SELECT * FROM profiles WHERE user_id=?', (user_id,)).fetchone()
    if not user:
        flash('User not found.', 'danger')
        return redirect(url_for('dashboard'))
    return render_template('view_profile.html', profile=prof, user=user)

# ─── JOBS ─────────────────────────────────────────────────────────────────────

@app.route('/jobs')
def jobs():
    db = get_db()
    search = request.args.get('search', '')
    location = request.args.get('location', '')
    job_type = request.args.get('job_type', '')
    query = '''SELECT j.*, u.username as poster_name,
               (SELECT COUNT(*) FROM applications a WHERE a.job_id=j.id) as app_count
               FROM jobs j JOIN users u ON j.poster_id=u.id WHERE j.is_active=1'''
    params = []
    if search:
        query += ' AND (j.title LIKE ? OR j.company LIKE ? OR j.description LIKE ?)'
        params += [f'%{search}%', f'%{search}%', f'%{search}%']
    if location:
        query += ' AND j.location LIKE ?'
        params.append(f'%{location}%')
    if job_type:
        query += ' AND j.job_type=?'
        params.append(job_type)
    query += ' ORDER BY j.created_at DESC'
    job_list = db.execute(query, params).fetchall()
    return render_template('jobs.html', jobs=job_list, search=search, location=location, job_type=job_type)

@app.route('/jobs/post', methods=['GET', 'POST'])
@login_required
@role_required('poster')
def post_job():
    if request.method == 'POST':
        db = get_db()
        db.execute('''INSERT INTO jobs (poster_id,title,company,location,job_type,salary,
            description,requirements,benefits,deadline) VALUES (?,?,?,?,?,?,?,?,?,?)''', (
            session['user_id'], request.form['title'], request.form['company'],
            request.form['location'], request.form['job_type'], request.form.get('salary'),
            request.form['description'], request.form.get('requirements'),
            request.form.get('benefits'), request.form.get('deadline')
        ))
        db.commit()
        flash('Job posted successfully!', 'success')
        return redirect(url_for('dashboard'))
    return render_template('post_job.html')

@app.route('/jobs/<int:job_id>')
def job_detail(job_id):
    db = get_db()
    job = db.execute('''SELECT j.*, u.username as poster_name
        FROM jobs j JOIN users u ON j.poster_id=u.id WHERE j.id=?''', (job_id,)).fetchone()
    if not job:
        flash('Job not found.', 'danger')
        return redirect(url_for('jobs'))
    already_applied = False
    if 'user_id' in session:
        already_applied = db.execute('SELECT id FROM applications WHERE job_id=? AND applicant_id=?',
                                     (job_id, session['user_id'])).fetchone() is not None
    app_count = db.execute('SELECT COUNT(*) FROM applications WHERE job_id=?', (job_id,)).fetchone()[0]
    return render_template('job_detail.html', job=job, already_applied=already_applied, app_count=app_count)

@app.route('/jobs/<int:job_id>/apply', methods=['GET', 'POST'])
@login_required
@role_required('seeker')
def apply_job(job_id):
    db = get_db()
    job = db.execute('SELECT * FROM jobs WHERE id=? AND is_active=1', (job_id,)).fetchone()
    if not job:
        flash('Job not available.', 'danger')
        return redirect(url_for('jobs'))
    already = db.execute('SELECT id FROM applications WHERE job_id=? AND applicant_id=?',
                         (job_id, session['user_id'])).fetchone()
    if already:
        flash('You already applied to this job.', 'warning')
        return redirect(url_for('job_detail', job_id=job_id))
    if request.method == 'POST':
        cover_letter = request.form.get('cover_letter', '')
        db.execute('INSERT INTO applications (job_id, applicant_id, cover_letter) VALUES (?,?,?)',
                   (job_id, session['user_id'], cover_letter))
        db.commit()
        flash('Application submitted successfully!', 'success')
        return redirect(url_for('dashboard'))
    return render_template('apply_job.html', job=job)

@app.route('/jobs/<int:job_id>/applicants')
@login_required
@role_required('poster')
def job_applicants(job_id):
    db = get_db()
    job = db.execute('SELECT * FROM jobs WHERE id=? AND poster_id=?',
                     (job_id, session['user_id'])).fetchone()
    if not job:
        flash('Job not found.', 'danger')
        return redirect(url_for('dashboard'))
    applicants = db.execute('''
        SELECT a.*, u.username, p.full_name, p.email, p.phone, p.location, p.skills, p.bio
        FROM applications a
        JOIN users u ON a.applicant_id = u.id
        LEFT JOIN profiles p ON p.user_id = u.id
        WHERE a.job_id=? ORDER BY a.applied_at DESC
    ''', (job_id,)).fetchall()
    return render_template('job_applicants.html', job=job, applicants=applicants)

@app.route('/applications/<int:app_id>/status', methods=['POST'])
@login_required
@role_required('poster')
def update_app_status(app_id):
    status = request.form.get('status')
    if status in ['pending', 'reviewed', 'shortlisted', 'rejected']:
        db = get_db()
        db.execute('''UPDATE applications SET status=? WHERE id=? AND job_id IN
            (SELECT id FROM jobs WHERE poster_id=?)''', (status, app_id, session['user_id']))
        db.commit()
        flash(f'Application status updated to {status}.', 'success')
    return redirect(request.referrer or url_for('dashboard'))

@app.route('/jobs/<int:job_id>/toggle', methods=['POST'])
@login_required
@role_required('poster')
def toggle_job(job_id):
    db = get_db()
    job = db.execute('SELECT is_active FROM jobs WHERE id=? AND poster_id=?',
                     (job_id, session['user_id'])).fetchone()
    if job:
        new_status = 0 if job['is_active'] else 1
        db.execute('UPDATE jobs SET is_active=? WHERE id=?', (new_status, job_id))
        db.commit()
        flash('Job status updated.', 'success')
    return redirect(url_for('dashboard'))

# ─── ADMIN ───────────────────────────────────────────────────────────────────

@app.route('/admin')
@admin_required
def admin_dashboard():
    db = get_db()
    stats = {
        'total_users':    db.execute('SELECT COUNT(*) FROM users WHERE role != "admin"').fetchone()[0],
        'total_seekers':  db.execute("SELECT COUNT(*) FROM users WHERE role='seeker'").fetchone()[0],
        'total_posters':  db.execute("SELECT COUNT(*) FROM users WHERE role='poster'").fetchone()[0],
        'total_jobs':     db.execute('SELECT COUNT(*) FROM jobs').fetchone()[0],
        'active_jobs':    db.execute('SELECT COUNT(*) FROM jobs WHERE is_active=1').fetchone()[0],
        'total_apps':     db.execute('SELECT COUNT(*) FROM applications').fetchone()[0],
        'pending_apps':   db.execute("SELECT COUNT(*) FROM applications WHERE status='pending'").fetchone()[0],
    }
    recent_users = db.execute(
        "SELECT * FROM users WHERE role != 'admin' ORDER BY created_at DESC LIMIT 5"
    ).fetchall()
    recent_jobs = db.execute('''
        SELECT j.*, u.username as poster_name,
               (SELECT COUNT(*) FROM applications a WHERE a.job_id=j.id) as app_count
        FROM jobs j JOIN users u ON j.poster_id=u.id
        ORDER BY j.created_at DESC LIMIT 5
    ''').fetchall()
    return render_template('admin_dashboard.html', stats=stats,
                           recent_users=recent_users, recent_jobs=recent_jobs)

@app.route('/admin/users')
@admin_required
def admin_users():
    db = get_db()
    search = request.args.get('search', '')
    role_filter = request.args.get('role', '')
    query = "SELECT u.*, (SELECT COUNT(*) FROM applications WHERE applicant_id=u.id) as app_count, (SELECT COUNT(*) FROM jobs WHERE poster_id=u.id) as job_count FROM users u WHERE u.role != 'admin'"
    params = []
    if search:
        query += ' AND (u.username LIKE ?)'
        params.append(f'%{search}%')
    if role_filter:
        query += ' AND u.role=?'
        params.append(role_filter)
    query += ' ORDER BY u.created_at DESC'
    users = db.execute(query, params).fetchall()
    return render_template('admin_users.html', users=users, search=search, role_filter=role_filter)

@app.route('/admin/users/<int:user_id>/delete', methods=['POST'])
@admin_required
def admin_delete_user(user_id):
    db = get_db()
    user = db.execute('SELECT * FROM users WHERE id=? AND role != "admin"', (user_id,)).fetchone()
    if not user:
        flash('User not found.', 'danger')
        return redirect(url_for('admin_users'))
    db.execute('DELETE FROM applications WHERE applicant_id=?', (user_id,))
    db.execute('DELETE FROM applications WHERE job_id IN (SELECT id FROM jobs WHERE poster_id=?)', (user_id,))
    db.execute('DELETE FROM jobs WHERE poster_id=?', (user_id,))
    db.execute('DELETE FROM profiles WHERE user_id=?', (user_id,))
    db.execute('DELETE FROM users WHERE id=?', (user_id,))
    db.commit()
    flash(f'User "{user["username"]}" and all their data deleted.', 'success')
    return redirect(url_for('admin_users'))

@app.route('/admin/jobs')
@admin_required
def admin_jobs():
    db = get_db()
    search = request.args.get('search', '')
    status_filter = request.args.get('status', '')
    query = '''SELECT j.*, u.username as poster_name,
               (SELECT COUNT(*) FROM applications a WHERE a.job_id=j.id) as app_count
               FROM jobs j JOIN users u ON j.poster_id=u.id WHERE 1=1'''
    params = []
    if search:
        query += ' AND (j.title LIKE ? OR j.company LIKE ?)'
        params += [f'%{search}%', f'%{search}%']
    if status_filter == 'active':
        query += ' AND j.is_active=1'
    elif status_filter == 'inactive':
        query += ' AND j.is_active=0'
    query += ' ORDER BY j.created_at DESC'
    job_list = db.execute(query, params).fetchall()
    return render_template('admin_jobs.html', jobs=job_list, search=search, status_filter=status_filter)

@app.route('/admin/jobs/<int:job_id>/delete', methods=['POST'])
@admin_required
def admin_delete_job(job_id):
    db = get_db()
    job = db.execute('SELECT * FROM jobs WHERE id=?', (job_id,)).fetchone()
    if not job:
        flash('Job not found.', 'danger')
        return redirect(url_for('admin_jobs'))
    db.execute('DELETE FROM applications WHERE job_id=?', (job_id,))
    db.execute('DELETE FROM jobs WHERE id=?', (job_id,))
    db.commit()
    flash(f'Job "{job["title"]}" deleted.', 'success')
    return redirect(url_for('admin_jobs'))

@app.route('/admin/jobs/<int:job_id>/toggle', methods=['POST'])
@admin_required
def admin_toggle_job(job_id):
    db = get_db()
    job = db.execute('SELECT is_active FROM jobs WHERE id=?', (job_id,)).fetchone()
    if job:
        db.execute('UPDATE jobs SET is_active=? WHERE id=?', (0 if job['is_active'] else 1, job_id))
        db.commit()
        flash('Job status updated.', 'success')
    return redirect(url_for('admin_jobs'))

@app.route('/admin/applications')
@admin_required
def admin_applications():
    db = get_db()
    status_filter = request.args.get('status', '')
    query = '''SELECT a.*, u.username as applicant_name, j.title as job_title,
               j.company, pu.username as poster_name
               FROM applications a
               JOIN users u ON a.applicant_id=u.id
               JOIN jobs j ON a.job_id=j.id
               JOIN users pu ON j.poster_id=pu.id
               WHERE 1=1'''
    params = []
    if status_filter:
        query += ' AND a.status=?'
        params.append(status_filter)
    query += ' ORDER BY a.applied_at DESC'
    apps = db.execute(query, params).fetchall()
    return render_template('admin_applications.html', applications=apps, status_filter=status_filter)

@app.route('/admin/applications/<int:app_id>/delete', methods=['POST'])
@admin_required
def admin_delete_application(app_id):
    db = get_db()
    db.execute('DELETE FROM applications WHERE id=?', (app_id,))
    db.commit()
    flash('Application deleted.', 'success')
    return redirect(request.referrer or url_for('admin_applications'))

if __name__ == '__main__':
    init_db()
    # Create default admin account
    with app.app_context():
        db = get_db()
        from werkzeug.security import generate_password_hash
        existing = db.execute("SELECT id FROM users WHERE username='admin'").fetchone()
        if not existing:
            db.execute('INSERT INTO users (username, password, role) VALUES (?,?,?)',
                       ('admin', generate_password_hash('admin123'), 'admin'))
            db.commit()
            print('✓ Admin account created: username=admin, password=admin123')
    app.run(debug=True,host="0.0.0.0")