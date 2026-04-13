import sqlite3
from contextlib import contextmanager


DATABASE_NAME = "app.db"


def get_db_connection():
    """Получение соединения с базой данных"""
    conn = sqlite3.connect(DATABASE_NAME)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    """Инициализация базы данных - создание таблицы users"""
    with get_db_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                password TEXT NOT NULL
            )
        """)
        conn.commit()


@contextmanager
def db_session():
    """Контекстный менеджер для работы с БД"""
    conn = get_db_connection()
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()