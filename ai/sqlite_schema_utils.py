"""Minimal SQLite statement execution shared by versioned schema owners.

No runtime paths, repository access, or database migrations are triggered on import.
"""
from __future__ import annotations
import sqlite3


def execute_statements(conn: sqlite3.Connection, script: str) -> None:
    for statement in script.split(";"):
        statement = statement.strip()
        if statement:
            conn.execute(statement)
