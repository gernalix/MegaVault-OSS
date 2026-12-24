import sqlite3
import tempfile
import unittest
from pathlib import Path
from ai.kuma_incidents import record
from ai.megavault_core import create_incident_tables
from ai.incident_tags import create_tag

class IncidentTests(unittest.TestCase):
    def test_replay_down_up_and_reopen_preserves_one_episode(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'registry.sqlite'
            with sqlite3.connect(path) as c:
                c.execute('create table projects(project_id integer primary key)')
                c.execute('insert into projects values(15)')
                create_incident_tables(c)
                create_tag(c, "monitor")
            event=dict(monitor_id=40,heartbeat_id=100,status=0,active=True,
                       time='2026-10-20 14:00:00',monitor_name='Service',msg='secret not retained')
            incident=record(path,event,15)
            self.assertEqual(record(path,event,15),incident)
            record(path,{**event,'heartbeat_id':101,'status':1},15,incident)
            record(path,{**event,'heartbeat_id':102},15,incident)
            with sqlite3.connect(path) as c:
                self.assertEqual(c.execute('select count(*) from incidents').fetchone()[0],1)
                self.assertEqual(c.execute('select count(*) from incident_events').fetchone()[0],3)
                self.assertEqual(c.execute("select t.name from incident_tags it join tags t on t.tag_id=it.tag_id").fetchall(), [('monitor',)])
                self.assertEqual(c.execute('select status from incidents').fetchone()[0],'open')
                self.assertNotIn('secret',str(c.execute('select * from incident_events').fetchall()))
            with self.assertRaises(ValueError):
                record(path,{**event,'heartbeat_id':103,'monitor_id':41},15,incident)
