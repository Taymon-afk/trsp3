#!/usr/bin/env python
"""Скрипт для создания таблицы users в SQLite"""
from database import init_db

if __name__ == "__main__":
    init_db()
    print("Database initialized successfully!")