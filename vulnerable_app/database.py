import os
import sqlite3
from contextlib import closing

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, 'app.db')
SCHEMA_PATH = os.path.join(BASE_DIR, 'schema.sql')


def get_db_connection():
    conn = sqlite3.connect(DB_PATH, timeout=5)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    with open(SCHEMA_PATH, 'r', encoding='utf-8') as f:
        schema = f.read()
    with closing(get_db_connection()) as conn:
        conn.executescript(schema)
        conn.commit()


def query_vulnerable(sql):
    """
    Execute raw SQL directly (intentionally vulnerable).
    """
    with closing(get_db_connection()) as conn:
        cur = conn.cursor()
        cur.execute(sql)
        rows = cur.fetchall()
        return [dict(r) for r in rows]


def query_secure(sql, params=()):
    """
    Execute parameterized SQL safely.
    """
    with closing(get_db_connection()) as conn:
        cur = conn.cursor()
        cur.execute(sql, params)
        rows = cur.fetchall()
        return [dict(r) for r in rows]


def execute_secure(sql, params=()):
    with closing(get_db_connection()) as conn:
        cur = conn.cursor()
        cur.execute(sql, params)
        conn.commit()