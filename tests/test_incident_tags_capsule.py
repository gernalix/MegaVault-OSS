"""Compatibility and strict semantics of the independent incident-tag module."""
import sqlite3
import unittest

from ai import incident_tags
from ai import megavault_core


class IncidentTagsCapsuleTest(unittest.TestCase):
    def test_historical_core_imports_reexport_same_objects(self):
        for name in (
            "CANONICAL_TAG_RE",
            "DEFAULT_CANONICAL_TAGS",
            "TagConflictError",
            "normalize_tag_name",
            "resolve_tag",
            "add_tag_alias",
            "search_incidents_by_tags",
            "create_incident",
        ):
            self.assertIs(getattr(megavault_core, name), getattr(incident_tags, name))

    def test_tag_alias_resolution_and_collision(self):
        with sqlite3.connect(":memory:") as conn:
            conn.executescript(
                "CREATE TABLE tags(tag_id INTEGER PRIMARY KEY, name TEXT UNIQUE COLLATE NOCASE, description TEXT);"
                "CREATE TABLE tag_aliases(alias TEXT PRIMARY KEY COLLATE NOCASE, tag_id INTEGER NOT NULL);"
            )
            tag_id, name = incident_tags.create_tag(conn, "test_area")
            self.assertEqual(name, "test_area")
            incident_tags.add_tag_alias(conn, "friendly_name", "test_area")
            self.assertEqual(incident_tags.resolve_tag(conn, "friendly_name"), (tag_id, name))
            with self.assertRaises(incident_tags.TagConflictError):
                incident_tags.create_tag(conn, "friendly_name")


if __name__ == "__main__":
    unittest.main()
