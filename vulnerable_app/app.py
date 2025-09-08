import argparse
import logging
import os
import time
from flask import Flask, render_template, request, redirect, url_for, flash
from database import init_db, query_vulnerable, query_secure

app = Flask(__name__)
app.secret_key = "dev-secret-key"

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
LOG_DIR = os.path.abspath(os.path.join(BASE_DIR, '..', 'logs'))
APP_LOG = os.path.join(LOG_DIR, 'app.log')

os.makedirs(LOG_DIR, exist_ok=True)
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s %(levelname)s %(message)s',
    handlers=[
        logging.FileHandler(APP_LOG),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger(__name__)


@app.route('/')
def index():
    return render_template('index.html')


# VULNERABLE LOGIN: Builds SQL string directly
@app.route('/vuln/login', methods=['GET', 'POST'])
def vuln_login():
    error = None
    if request.method == 'POST':
        username = request.form.get('username', '')
        password = request.form.get('password', '')
        sql = f"SELECT * FROM users WHERE username = '{username}' AND password = '{password}'"
        logger.info(f"[VULN_LOGIN] SQL: {sql}")
        try:
            rows = query_vulnerable(sql)
            if rows:
                flash('Login successful (vulnerable)!', 'success')
                logger.info(f"[VULN_LOGIN] SUCCESS user={username}")
                return redirect(url_for('index'))
            else:
                error = 'Invalid credentials.'
        except Exception as e:
            error = f"Error: {e}"
            logger.exception("[VULN_LOGIN] Exception")
    return render_template('login.html', title='Vulnerable Login', action='vuln/login', error=error)


# SECURE LOGIN: Uses parameterized query
@app.route('/secure/login', methods=['GET', 'POST'])
def secure_login():
    error = None
    if request.method == 'POST':
        username = request.form.get('username', '')
        password = request.form.get('password', '')
        sql = "SELECT * FROM users WHERE username = ? AND password = ?"
        logger.info(f"[SECURE_LOGIN] SQL: {sql} params=({username}, ****)")
        try:
            rows = query_secure(sql, (username, password))
            if rows:
                flash('Login successful (secure)!', 'success')
                logger.info(f"[SECURE_LOGIN] SUCCESS user={username}")
                return redirect(url_for('index'))
            else:
                error = 'Invalid credentials.'
        except Exception as e:
            error = f"Error: {e}"
            logger.exception("[SECURE_LOGIN] Exception")
    return render_template('login.html', title='Secure Login', action='secure/login', error=error)


# VULNERABLE SEARCH: Raw concatenation enables boolean/time-based SQLi
@app.route('/vuln/search', methods=['GET', 'POST'])
def vuln_search():
    results = []
    error = None
    q = ''
    if request.method == 'POST':
        q = request.form.get('q', '')
        sql = f"SELECT id, username, email FROM users WHERE username LIKE '%{q}%'"
        logger.info(f"[VULN_SEARCH] SQL: {sql}")
        start = time.time()
        try:
            results = query_vulnerable(sql)
        except Exception as e:
            error = f"Error: {e}"
            logger.exception("[VULN_SEARCH] Exception")
        finally:
            elapsed = (time.time() - start) * 1000
            logger.info(f"[VULN_SEARCH] elapsed_ms={elapsed:.2f}")
    return render_template('search.html', title='Vulnerable Search', action='vuln/search', q=q, results=results, error=error)


# SECURE SEARCH: Parameterized
@app.route('/secure/search', methods=['GET', 'POST'])
def secure_search():
    results = []
    error = None
    q = ''
    if request.method == 'POST':
        q = request.form.get('q', '')
        sql = "SELECT id, username, email FROM users WHERE username LIKE ?"
        like = f"%{q}%"
        logger.info(f"[SECURE_SEARCH] SQL: {sql} params=({like})")
        try:
            results = query_secure(sql, (like,))
        except Exception as e:
            error = f"Error: {e}"
            logger.exception("[SECURE_SEARCH] Exception")
    return render_template('search.html', title='Secure Search', action='secure/search', q=q, results=results, error=error)


@app.route('/logs')
def view_logs():
    # Lightly read last part of app.log for demo
    try:
        with open(APP_LOG, 'r', encoding='utf-8', errors='ignore') as f:
            content = f.read()[-10000:]
    except FileNotFoundError:
        content = 'No logs yet.'
    return render_template('logs.html', content=content)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--init-db', action='store_true', help='Initialize the SQLite database with sample data')
    parser.add_argument('--host', default='127.0.0.1')
    parser.add_argument('--port', default=5000, type=int)
    args = parser.parse_args()

    if args.init_db:
        init_db()
        print('Database initialized.')

    app.run(host=args.host, port=args.port, debug=True)