from contextlib import closing, redirect_stderr, redirect_stdout
import hashlib
import io
import json
import os
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from tools.operational_checks import __main__ as cli, preflight, processes, threads


class Reports(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.state = self.root/"state"
        self.path = self.root/"input"
        self.path.write_bytes(b"demo")
        self.digest = hashlib.sha256(b"demo").hexdigest()

    def invoke(self, args, data=None, expected=0):
        out, err = io.StringIO(), io.StringIO()
        source = data if isinstance(data, str) else json.dumps(data)
        with patch("sys.stdin", io.StringIO(source)), redirect_stdout(out), redirect_stderr(err):
            code = cli.main(["--state-dir", str(self.state), *map(str,args)])
        self.assertEqual(code, expected, out.getvalue()+err.getvalue())
        return json.loads(out.getvalue() or err.getvalue())

    def assignments(self, data, *args, expected=0):
        return self.invoke(["stato-incarichi","--since","one","--changed-only","--stdin",*args],
                           data, expected)

    def test_revision_and_terminal_proof(self):
        item = {"type":"agentMessage","id":"a","text":"private-sample"}
        turn = {"id":"turn-1","status":"running","items":[item]}
        row = {"thread":{"id":"job","owner":"secret-owner","turns":[turn]}}
        a = self.assignments(row)
        self.assertFalse(a["changes"][0]["verify_result"])
        self.assertEqual(self.assignments(row)["changes"], [])
        item["text"] = "private-edit"
        b = self.assignments(row)
        self.assertNotEqual(a["changes"][0]["revision"], b["changes"][0]["revision"])
        turn["status"] = "completed"
        done = self.assignments(row)["changes"][0]
        self.assertTrue(done["verify_result"])
        self.assertIsNone(done["evidence"])
        item["phase"] = "final"
        complete = self.assignments(row)["changes"][0]
        self.assertTrue(complete["evidence"])
        self.assertEqual(self.assignments(row)["changes"], [])
        self.assertFalse(self.assignments(row, "--force")["changes"][0]["changed"])
        for text in ("private-edit","private-sample","secret-owner"):
            self.assertNotIn(text, json.dumps([a,b,done,complete]))
            self.assertNotIn(text.encode(), (self.state/"observations.sqlite").read_bytes())

    def test_timeout_backoff_no_read_and_deadline(self):
        with patch.object(threads, "native_rows", side_effect=AssertionError):
            a = self.assignments({"timedOut":True})
            b = self.assignments({"timed_out":True})
            self.assertGreater(b["retry_after"], a["retry_after"])
            self.assertEqual(b["history_reads"],0)
            self.assertEqual(self.assignments({"timedOut":True},"--deadline",1,expected=2)["retry_after"],0)
            r = self.invoke(["stato-incarichi","--since","job","--timeout","--thread","tid"])
            self.assertEqual(r["status"],"NO_EVENT")

    def test_blocker_and_unknown(self):
        row = {"id":"job","status":"running"}
        self.assignments(row)
        row["blocked"] = "restricted information"
        r = self.assignments(row)
        self.assertEqual(r["changes"][0]["status"],"blocked")
        self.assertNotIn("restricted information", json.dumps(r))
        self.assertFalse(self.assignments(row)["changes"])
        self.assertEqual(self.assignments({"id":"missing"},expected=2)["status"], "PARTIAL")
        self.assignments({"threads":[row,row]},expected=3)
        self.assignments({"id":"../../bad"},expected=3)

    def test_native_reads_only_projection(self):
        path = self.root/"history.sqlite"
        with closing(sqlite3.connect(path)) as db, db:
            db.execute("CREATE TABLE thread_turns(thread_id,turn_id,rollout_ordinal,status,"
                       "final_agent_item_id,completed_at,error_json)")
            db.execute("CREATE TABLE thread_items(thread_id,turn_id,rollout_ordinal,item_id,"
                       "updated_at_ordinal,item_type,completed_at_ms)")
            db.execute("INSERT INTO thread_turns VALUES('job','t',1,'completed','answer',5000,NULL)")
            db.execute("INSERT INTO thread_items VALUES('job','t',2,'answer',3,'agentMessage',5000)")
        before = path.read_bytes()
        args = ["stato-incarichi","--since","demo","--history",path,"--thread","job","--changed-only"]
        a = self.invoke(args)
        self.assertTrue(a["changes"][0]["evidence"])
        self.assertFalse(self.invoke(args)["changes"])
        self.assertEqual(path.read_bytes(),before)
        self.assertEqual(self.invoke([*args,"--thread","other"], expected=2)["status"],"PARTIAL")

    def inspect(self, op, *args, expected=0):
        return self.invoke(["preflight-operazione","--check-only","--operation",op,*args],expected=expected)

    def test_no_escalation_when_session_repeats(self):
        who = dict(uid=51, no_new_privs=True, session="test")
        with patch.object(preflight,"session",return_value=who), patch("subprocess.run",side_effect=AssertionError):
            a = self.inspect("system-change","--path",self.path, expected=2)
            b = self.inspect("system-change","--path",self.path,"--previous",a["context"],expected=2)
            self.assertTrue(b["unchanged"])
            self.assertTrue(b["read_available"])
            self.assertIn("no_new_privileges",b["reasons"])
            self.assertEqual(b["privilege_attempts"],0)
            who.update(no_new_privs=False,session="other")
            c = self.inspect("system-change","--path",self.path,"--previous",a["context"],expected=2)
            self.assertFalse(c["unchanged"])
            self.assertFalse(c["authorization_granted"])
            self.assertIn("external_authorization_required", c["reasons"])
        self.assertEqual(self.path.read_bytes(),b"demo")
        self.assertFalse(self.state.exists())

    def test_backup_requires_exact_mount_and_device(self):
        dest=self.root/"backup"
        dest.mkdir()
        args = ["--path",self.path,"--mount",dest,"--device","8:4"]
        with patch.object(preflight,"mount_info",return_value=None):
            self.assertIn("mount_missing_or_ambiguous",self.inspect("backup",*args,expected=2)["reasons"])
        with patch.object(preflight,"mount_info",return_value=("1","8:4","/dev/temp",["rw"])):
            self.assertTrue(self.inspect("backup",*args)["checks_passed"])
            r=self.inspect("backup",*args[:-1],"8:5",expected=2)
            self.assertIn("unexpected_device",r["reasons"])
            r=self.inspect("backup",*args,"--min-free-mib",10**12,expected=2)
            self.assertIn("insufficient_space",r["reasons"])
        self.assertFalse(list(dest.iterdir()))

    def test_plan_and_authorized_readback(self):
        a = self.inspect("read","--path",self.path,"--plan",self.path,"--revision",self.digest)
        self.assertTrue(a["checks_passed"])
        b = self.inspect("verify-file","--path",self.path,"--expected-sha256",self.digest)
        self.assertTrue(b["file_matches"])
        self.path.write_bytes(b"new")
        c = self.inspect("read","--path",self.path,"--plan",self.path,"--revision",self.digest,
                         "--previous",a["context"],expected=2)
        self.assertIn("plan_revision_changed",c["reasons"])
        self.assertFalse(c["unchanged"])
        d = self.inspect("verify-file","--path",self.path,"--expected-sha256",self.digest,expected=2)
        self.assertFalse(d["file_matches"])
        self.assertNotIn("new", d.values())

    def test_path_guardrails(self):
        link = self.root/"alias"
        link.symlink_to(self.path)
        self.inspect("read","--path",link,expected=3)
        self.inspect("read","--path",self.root/"absent",expected=2)
        self.inspect("write","--path",self.path,"--revision",self.digest,expected=3)
        self.inspect("read","--path",self.path,"--min-free-mib",3,expected=3)
        with patch.dict(os.environ,XDG_RUNTIME_DIR=str(self.root)):
            r=self.inspect("user-service", expected=2)
            self.assertIn("user_bus_unavailable",r["reasons"])

    def proc(self, rows, expected=0):
        payload = {"processes":rows} if isinstance(rows,list) else rows
        return self.invoke(["stato-processi","--summary","--since","job","--stdin"],payload,expected)

    def test_progress_duplicate_and_final_line_without_newline(self):
        step=dict(pid=24, started_at="t1", output="line\n", total=2, completed=1)
        done=dict(step, phase="completed", exit_code=0, output="line\nend", completed=2)
        r=self.proc([step,step,done])
        self.assertEqual(len(r["changes"]),2)
        self.assertEqual(r["metrics"]["bytes"],8)
        self.assertEqual(r["metrics"]["empty"],1)
        self.assertEqual(r["metrics"]["suppressed"],1)
        event=r["changes"][-1]
        self.assertEqual(event["outcome"],"success")
        self.assertFalse(event["final_newline"])
        self.assertEqual(event["sha256"],hashlib.sha256(b"end").hexdigest())
        self.assertEqual(self.proc(done)["changes"],[])

    def test_process_identity_and_timeout(self):
        a=dict(pid=11, started_at="a", output="job-a")
        b=dict(pid=11, started_at="b", output="job-b")
        r=self.proc([a,b])
        self.assertTrue(r["changes"][1]["pid_reused"])
        self.assertEqual(r["changes"][1]["new_bytes"],5)
        check=self.proc(dict(b,timed_out=True), expected=2)
        self.assertTrue(check["changes"][0]["verify_same_process"])
        self.assertEqual(check["starts"],0)
        self.assertEqual(self.proc(dict(pid=11,phase="vanished"), expected=2)["changes"][0]["outcome"],
                         "unverified")
        self.proc(dict(pid=11,phase="running"),expected=3)

    def test_never_skip_interaction_or_error(self):
        prompt=dict(pid=2,started_at="t", output="Password: ",observed_at=999)
        with patch.object(processes.time, "time",return_value=1000):
            r=self.proc([prompt,prompt], expected=2)
            self.assertEqual(r["metrics"]["interactions"],2)
            self.assertEqual(r["changes"][0]["delay_ms"],1000)
            end=dict(prompt,output="Password: \nError: private-diagnostic", phase="failed", exit_code=1)
            fail=self.proc(end,expected=2)
            self.assertEqual(fail["metrics"]["errors"],1)
            self.assertEqual(fail["changes"][0]["outcome"],"failure")
        self.assertNotIn("private-diagnostic", json.dumps(fail))
        self.assertNotIn(b"private-diagnostic",(self.state/"observations.sqlite").read_bytes())

    def test_chunks_utf8_retry_missing_data_and_recovery(self):
        item=dict(pid=2, started_at="time", output="è",offset=0)
        self.assertEqual(self.proc(item)["changes"][0]["next_offset"],2)
        lost=self.proc(dict(item, offset=8,output="abc"),expected=2)
        self.assertTrue(lost["changes"][0]["output_gap"])
        self.assertEqual(lost["changes"][0]["next_offset"],2)
        self.proc(dict(pid=2,started_at="time"),expected=2)
        fix = dict(item,offset=2,output="abc")
        self.assertEqual(self.proc(fix)["changes"][0]["next_offset"],5)
        self.assertEqual(self.proc(fix)["metrics"]["suppressed"],1)
        self.proc(dict(pid=2,started_at="time", phase="completed"),expected=2)

    def test_invalid_batch_rolls_back(self):
        row = dict(pid=4,started_at="t1",total=2,completed=1)
        self.proc([row,dict(row,completed=3)], expected=3)
        self.assertTrue(self.proc(row)["changes"])
        self.proc(dict(row, exit_code=0),expected=3)
        self.proc(dict(row,pid=True),expected=3)

    def test_observe_native_pid_without_command_line(self):
        r=self.invoke(["stato-processi","--summary","--since","native","--pid",os.getpid()])
        self.assertEqual(r["changes"][0]["phase"],"running")
        self.assertNotIn("cmdline",json.dumps(r))

    def test_unrelated_state_database_untouched(self):
        self.state.mkdir(mode=0o700)
        db_path = self.state/"observations.sqlite"
        with closing(sqlite3.connect(db_path)) as db, db:
            db.execute("CREATE TABLE unrelated(n)")
        db_path.chmod(0o600)
        content=db_path.read_bytes()
        self.assignments({"id":"job","status":"running"},expected=3)
        self.assertEqual(db_path.read_bytes(),content)
