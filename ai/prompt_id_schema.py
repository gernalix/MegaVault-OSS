"""Prompt ID registry schema and integrity constraints.

This capsule manages only schema objects; no allocation, materialization,
workflow, or side effects beyond its supplied SQLite connection.
"""
from __future__ import annotations
import sqlite3
from .sqlite_schema_utils import execute_statements


def ensure_prompt_id_schema(conn: sqlite3.Connection) -> bool:
    required_objects = {
        "table": {"prompt_id_registry", "prompt_id_events", "prompt_id_allocation_requests"},
        "index": {
            "idx_prompt_id_parent",
            "idx_prompt_id_project_created",
            "idx_prompt_id_status",
            "idx_prompt_id_events_prompt",
        },
        "trigger": {
            "prompt_id_registry_no_delete",
            "prompt_id_identity_immutable",
            "prompt_id_hash_immutable_after_set",
            "prompt_id_state_transition_guard",
            "prompt_id_events_no_update",
            "prompt_id_events_no_delete",
            "prompt_id_event_allocated",
            "prompt_id_event_state_change",
            "prompt_id_allocation_requests_no_update",
            "prompt_id_allocation_requests_no_delete",
        },
    }
    existing = {
        kind: {
            row[0]
            for row in conn.execute(
                "select name from sqlite_master where type=?",
                (kind,),
            )
        }
        for kind in required_objects
    }
    changed = any(
        not names.issubset(existing[kind])
        for kind, names in required_objects.items()
    )

    execute_statements(
        conn,
        """
        CREATE TABLE IF NOT EXISTS prompt_id_registry (
          prompt_id INTEGER PRIMARY KEY
            CHECK (prompt_id BETWEEN 100000 AND 999999),
          parent_prompt_id INTEGER
            REFERENCES prompt_id_registry(prompt_id)
            ON UPDATE CASCADE ON DELETE RESTRICT,
          project_id INTEGER
            REFERENCES projects(project_id)
            ON UPDATE CASCADE ON DELETE SET NULL,
          source TEXT NOT NULL,
          status TEXT NOT NULL DEFAULT 'allocated'
            CHECK (status IN ('allocated', 'materialized', 'used', 'cancelled')),
          content_sha256 TEXT
            CHECK (
              content_sha256 IS NULL OR (
                length(content_sha256)=64
                AND content_sha256 NOT GLOB '*[^0-9a-f]*'
              )
            ),
          created_at_utc TEXT NOT NULL
            DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
          materialized_at_utc TEXT,
          used_at_utc TEXT,
          cancelled_at_utc TEXT,
          CHECK (parent_prompt_id IS NULL OR parent_prompt_id <> prompt_id),
          CHECK (
            (
              status='allocated'
              AND content_sha256 IS NULL
              AND materialized_at_utc IS NULL
              AND used_at_utc IS NULL
              AND cancelled_at_utc IS NULL
            )
            OR
            (
              status='materialized'
              AND content_sha256 IS NOT NULL
              AND materialized_at_utc IS NOT NULL
              AND used_at_utc IS NULL
              AND cancelled_at_utc IS NULL
            )
            OR
            (
              status='used'
              AND content_sha256 IS NOT NULL
              AND materialized_at_utc IS NOT NULL
              AND used_at_utc IS NOT NULL
              AND cancelled_at_utc IS NULL
            )
            OR
            (
              status='cancelled'
              AND used_at_utc IS NULL
              AND cancelled_at_utc IS NOT NULL
              AND (
                (
                  content_sha256 IS NULL
                  AND materialized_at_utc IS NULL
                )
                OR
                (
                  content_sha256 IS NOT NULL
                  AND materialized_at_utc IS NOT NULL
                )
              )
            )
          )
        );
        CREATE INDEX IF NOT EXISTS idx_prompt_id_parent
          ON prompt_id_registry(parent_prompt_id);
        CREATE INDEX IF NOT EXISTS idx_prompt_id_project_created
          ON prompt_id_registry(project_id, created_at_utc);
        CREATE INDEX IF NOT EXISTS idx_prompt_id_status
          ON prompt_id_registry(status, created_at_utc);
        CREATE TABLE IF NOT EXISTS prompt_id_allocation_requests (
          request_id TEXT PRIMARY KEY
            CHECK (
              length(request_id) BETWEEN 1 AND 180
              AND request_id NOT GLOB '*[^A-Za-z0-9._-]*'
            ),
          prompt_id INTEGER NOT NULL UNIQUE
            REFERENCES prompt_id_registry(prompt_id)
            ON UPDATE CASCADE ON DELETE RESTRICT,
          source TEXT NOT NULL,
          project_id INTEGER,
          parent_prompt_id INTEGER,
          created_at_utc TEXT NOT NULL
            DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
        );
        CREATE TABLE IF NOT EXISTS prompt_id_events (
          event_id INTEGER PRIMARY KEY AUTOINCREMENT,
          prompt_id INTEGER NOT NULL
            REFERENCES prompt_id_registry(prompt_id)
            ON UPDATE CASCADE ON DELETE RESTRICT,
          event_type TEXT NOT NULL
            CHECK (event_type IN ('allocated', 'materialized', 'used', 'cancelled')),
          event_at_utc TEXT NOT NULL
            DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
          detail TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_prompt_id_events_prompt
          ON prompt_id_events(prompt_id, event_id);
        """,
    )

    triggers = (
        """
        CREATE TRIGGER IF NOT EXISTS prompt_id_registry_no_delete
        BEFORE DELETE ON prompt_id_registry
        BEGIN
          SELECT RAISE(ABORT, 'PROMPT_ID_REUSE_FORBIDDEN');
        END
        """,
        """
        CREATE TRIGGER IF NOT EXISTS prompt_id_identity_immutable
        BEFORE UPDATE OF
          prompt_id, parent_prompt_id, project_id, source, created_at_utc
        ON prompt_id_registry
        WHEN
          NEW.prompt_id IS NOT OLD.prompt_id
          OR NEW.parent_prompt_id IS NOT OLD.parent_prompt_id
          OR NEW.project_id IS NOT OLD.project_id
          OR NEW.source IS NOT OLD.source
          OR NEW.created_at_utc IS NOT OLD.created_at_utc
        BEGIN
          SELECT RAISE(ABORT, 'PROMPT_ID_IDENTITY_IMMUTABLE');
        END
        """,
        """
        CREATE TRIGGER IF NOT EXISTS prompt_id_hash_immutable_after_set
        BEFORE UPDATE OF content_sha256 ON prompt_id_registry
        WHEN
          OLD.content_sha256 IS NOT NULL
          AND NEW.content_sha256 IS NOT OLD.content_sha256
        BEGIN
          SELECT RAISE(ABORT, 'PROMPT_ID_CONTENT_IMMUTABLE');
        END
        """,
        """
        CREATE TRIGGER IF NOT EXISTS prompt_id_state_transition_guard
        BEFORE UPDATE OF status ON prompt_id_registry
        WHEN
          NEW.status IS NOT OLD.status
          AND NOT (
            (OLD.status='allocated' AND NEW.status IN ('materialized', 'cancelled'))
            OR
            (OLD.status='materialized' AND NEW.status IN ('used', 'cancelled'))
          )
        BEGIN
          SELECT RAISE(ABORT, 'PROMPT_ID_INVALID_STATE_TRANSITION');
        END
        """,
        """
        CREATE TRIGGER IF NOT EXISTS prompt_id_events_no_update
        BEFORE UPDATE ON prompt_id_events
        BEGIN
          SELECT RAISE(ABORT, 'PROMPT_ID_EVENT_IMMUTABLE');
        END
        """,
        """
        CREATE TRIGGER IF NOT EXISTS prompt_id_events_no_delete
        BEFORE DELETE ON prompt_id_events
        BEGIN
          SELECT RAISE(ABORT, 'PROMPT_ID_EVENT_IMMUTABLE');
        END
        """,
        """
        CREATE TRIGGER IF NOT EXISTS prompt_id_allocation_requests_no_update
        BEFORE UPDATE ON prompt_id_allocation_requests
        BEGIN
          SELECT RAISE(ABORT, 'PROMPT_ID_REQUEST_IMMUTABLE');
        END
        """,
        """
        CREATE TRIGGER IF NOT EXISTS prompt_id_allocation_requests_no_delete
        BEFORE DELETE ON prompt_id_allocation_requests
        BEGIN
          SELECT RAISE(ABORT, 'PROMPT_ID_REQUEST_IMMUTABLE');
        END
        """,
        """
        CREATE TRIGGER IF NOT EXISTS prompt_id_event_allocated
        AFTER INSERT ON prompt_id_registry
        BEGIN
          INSERT INTO prompt_id_events(prompt_id, event_type)
          VALUES (NEW.prompt_id, 'allocated');
        END
        """,
        """
        CREATE TRIGGER IF NOT EXISTS prompt_id_event_state_change
        AFTER UPDATE OF status ON prompt_id_registry
        WHEN NEW.status IS NOT OLD.status
        BEGIN
          INSERT INTO prompt_id_events(prompt_id, event_type)
          VALUES (NEW.prompt_id, NEW.status);
        END
        """,
    )
    for trigger_sql in triggers:
        conn.execute(trigger_sql)
    return changed
