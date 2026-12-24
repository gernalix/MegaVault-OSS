import hashlib
import hmac
import json
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from contextlib import closing
from pathlib import Path
from urllib.parse import urlencode
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT))
from ai import command_catalog, command_run, telegram_command_webapp as web  # noqa: E402
from tools import telegram_command_webapp as http_web  # noqa: E402


def signed(token, user_id, stamp, **extra):
    values = {"auth_date": str(stamp), "query_id": "AAE-test", "user": json.dumps({"id": user_id, "first_name": "Test"}, separators=(",", ":")), **extra}
    check = "\n".join(f"{key}={values[key]}" for key in sorted(values))
    secret = hmac.new(b"WebAppData", token.encode(), hashlib.sha256).digest()
    values["hash"] = hmac.new(secret, check.encode(), hashlib.sha256).hexdigest()
    return urlencode(values)


class TelegramCommandWebAppTests(unittest.TestCase):
    token = "{}:test-token".format(123456)
    owner = 123456789

    def setUp(self):
        def route(kind):
            if kind == "mail":
                return dict(project="fixture-mail",operation="refresh_example")
            if kind == "status":
                return dict(project="fixture-sensor",operation="running",
                            helper=str(Path.home()/".local/bin/fixture-sensor"),
                            environment_flag="FIXTURE_MODE=1")
        self.enterContext(mock.patch("ai.installation.command_route",side_effect=route))

    def fixture(self, root: Path) -> Path:
        db = root / "db.sqlite"
        with closing(sqlite3.connect(db)) as conn, conn:
            conn.executescript("""
              pragma foreign_keys=on;
              create table projects(project_id integer primary key,slug text,name text,status text,archived integer);
              create table repositories(repository_id text primary key,project_id integer references projects,canonical integer,worktree_path text,status text);
              create table hosts(host_id text primary key,name text,kind text,os text,path_root text,role text,notes text);
              create table human_id_mappings(sigla text primary key,prefix text,number integer,service_id text,database_inventory_id text,external_key text,source_inventory_id text,status text,created_at text,tombstoned_at text);
              create table project_operations(operation_id integer primary key,project_id integer references projects,operation text,command text,scope text,host text,workdir text,risk_level text,notes text,source_kind text,source_ref text,execution_allowed integer,last_seen text,owner text,contract_version text,entrypoint text,argv_json text,input_schema_json text,prerequisites_json text,timeout_seconds integer,idempotency text,enabled_status text,provenance_json text,source_digest text,tombstoned_at text);
              insert into projects values(1,'one','One','active',0),(2,'two','Two','active',0);
              insert into hosts values('H1','fedora','local_workstation','Fedora Linux 44','/tmp','test',null);
            """)
            conn.execute("insert into repositories values('R1',1,1,?,'active')", (str(root),))
            conn.execute("insert into repositories values('R2',2,1,?,'active')", (str(root),))
            empty = json.dumps({"type":"object","properties":{},"required":[],"additionalProperties":False})
            for number, project, code, risk, idem in ((1,1,0,"low","read_only"),(2,1,4,"low","read_only"),(3,2,0,"high","non_idempotent")):
                conn.execute("""insert into project_operations values(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                    (number,project,"op"+str(number),"op","description","fedora",str(root),risk,None,"manual",None,0,None,"owner","megavault.command/v1",sys.executable,json.dumps(["-I","-c",f"import sys;sys.exit({code})"]),empty,"[]",5,idem,"enabled",None,f"{number:064x}",None))
            from ai.command_catalog import ensure_schema as ensure_catalog_schema
            ensure_catalog_schema(conn)
            command_run.ensure_schema(conn)
        for number in range(1,4):
            command_run.authorize(db,f"CMD{number}",actor="test",request_key=f"web-authorize-{number}",allow=True,confirm=f"CMD{number}")
        return db

    def test_eboks_result_is_bound_to_receipt_and_sanitized(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "report.json"
            receipt = {"project": "fixture-mail", "command_key": "refresh_example", "reference": "CR9", "status": "FAIL"}
            report = {key: 1 for key in web.EBOKS_COUNTS}
            report.update(reference="CR9", status="FAIL", reason="check_eboks_session_reauthenticate_mitid_if_expired", subject="private")
            path.write_text(json.dumps(report))
            result = web.attach_eboks_result(receipt, path)
            self.assertIn("MitID", result["reason"])
            self.assertNotIn("subject", result["sync_result"])
            self.assertEqual(1, result["sync_result"]["letters"])
            report["reference"] = "CR8"
            path.write_text(json.dumps(report))
            self.assertEqual(receipt, web.attach_eboks_result(receipt, path))

    @mock.patch("ai.command_run._runtime_os_id", return_value="fedora")
    @mock.patch("ai.command_run.shutil.which", return_value=None)
    def test_dryer_probe_requires_verified_reading_and_retains_only_state(self, _which, _os):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(Path, "home", return_value=Path(tmp)):
            root = Path(tmp)
            db = self.fixture(root)
            helper = root / ".local/bin/fixture-sensor"
            helper.parent.mkdir(parents=True)
            args = ["FIXTURE_MODE=1", str(helper), "status", "--timeout", "45"]
            with closing(sqlite3.connect(db)) as conn, conn:
                conn.execute("UPDATE projects SET slug='fixture-sensor' WHERE project_id=1")
                conn.execute("""UPDATE project_operations SET operation='running', entrypoint='/usr/bin/env',
                                argv_json=?,source_digest=? WHERE operation_id=1""", (json.dumps(args), "d"*64))
            command_run.authorize(db, "CMD1", actor="test", request_key="authorize-dryer-probe",
                                  allow=True, confirm="CMD1")
            identity = web.Identity(self.owner, int(time.time()), "a"*64)
            examples = (
                ("IDLE", 0, "PASS", "Asciugatrice ferma", "dryer_idle"),
                ("RUNNING", 0, "PASS", "Asciugatrice in funzione", "dryer_running"),
                ("IDLE", 1, "FAIL", "Stato asciugatrice non disponibile", "dryer_unavailable"),
                ("UNKNOWN", 0, "FAIL", "Stato asciugatrice non disponibile", "dryer_unavailable"),
                ("RUNNING\nIDLE", 0, "FAIL", "Stato asciugatrice non disponibile", "dryer_unavailable"),
            )
            previous = []
            for index, (state, code, status, title, reason) in enumerate(examples):
                with self.subTest(state=state, code=code):
                    line = f"{state}: campioni nuovi ricevuti via SSH (RMS 0.123). Fedora e relay Oracle attivi."
                    helper.write_text("#!/usr/bin/python3 -I\nimport sys\n"
                                      f"print({line!r})\nprint('private-error', file=sys.stderr)\n"
                                      f"sys.exit({code})\n")
                    helper.chmod(0o700)
                    payload = {"command":"CMD1", "inputs":{}, "nonce":f"test-dryer-probe-{index}"}
                    reply = web.run(db, identity, payload)
                    self.assertEqual((status, title, code), (reply["status"], reply["result_title"], reply["exit_code"]))
                    self.assertIn(title, reply["reason"])
                    previous.append((reply["reference"], title, reason, payload))
            for ref, title, reason, payload in previous:
                # A subsequent sample or a duplicate request must not relabel an earlier receipt.
                detail = web.receipt(db, ref)
                self.assertEqual(title, detail["result_title"])
                duplicate = web.run(db, identity, payload)
                self.assertTrue(duplicate["duplicate"])
                self.assertEqual((ref, title), (duplicate["reference"], duplicate["result_title"]))
                self.assertNotIn("private-", json.dumps(detail))
                self.assertNotIn("RMS", json.dumps(detail))
                with closing(sqlite3.connect(db)) as conn, conn:
                    row = conn.execute("SELECT reason FROM command_runs WHERE cr_ref=?", (ref,)).fetchone()
                    self.assertEqual((reason,), row)
                    self.assertNotIn("private-", str(conn.execute("SELECT * FROM command_run_events").fetchall()))

    def test_dryer_status_does_not_infer_idle_from_legacy_failures_or_other_commands(self):
        record = {"project": "fixture-sensor", "command_key": "running", "status": "FAIL", "reason": "nonzero_exit"}
        self.assertEqual(record, web._panel_result(record))
        for change in ({"project": "other"}, {"command_key": "status"}, {"status": "BLOCKED"}):
            unrelated = {**record, "status": "PASS", "reason": "dryer_idle", **change}
            self.assertEqual(unrelated, web._panel_result(unrelated))
        timeout = web._panel_result({**record, "reason": "dryer_timeout"})
        self.assertEqual("Stato asciugatrice non disponibile", timeout["result_title"])
        for line in (b"", b"IDLE", b"RUNNING: unchecked",
                     b"IDLE: campioni nuovi ricevuti via SSH (RMS nan). Fedora e relay Oracle attivi.",
                     b"IDLE: campioni nuovi ricevuti via SSH " + b"x"*256):
            self.assertEqual(("FAIL", "dryer_unavailable"), command_run._dryer_observation(line))
        meta = {"project_slug": "fixture-sensor", "operation": "running", "idempotency": "read_only"}
        args = ["/usr/bin/env", "FIXTURE_MODE=1", str(Path.home() / ".local/bin/fixture-sensor"),
                "status", "--timeout", "45"]
        self.assertTrue(command_run._dryer_status_query(meta, args))
        self.assertFalse(command_run._dryer_status_query({**meta, "operation": "status"}, args))
        self.assertFalse(command_run._dryer_status_query(meta, [*args[:3], "running", *args[4:]]))

    def test_hmac_freshness_user_and_chat(self):
        now = int(time.time())
        raw = signed(self.token,self.owner,now)
        self.assertEqual(self.owner,web.verify_init_data(raw,bot_token=self.token,allowed_user_id=self.owner,now=now).user_id)
        for changed, reason in ((raw.replace("Test","Tamper"),"signature"),(signed(self.token,self.owner,now-301),"expired"),(signed(self.token,99,now),"forbidden")):
            with self.assertRaisesRegex(web.WebAppError,reason):
                web.verify_init_data(changed,bot_token=self.token,allowed_user_id=self.owner,now=now)
        bad_chat=signed(self.token,self.owner,now,chat=json.dumps({"id":99,"type":"private"}))
        with self.assertRaisesRegex(web.WebAppError,"chat_forbidden"):
            web.verify_init_data(bad_chat,bot_token=self.token,allowed_user_id=self.owner,now=now)

    @mock.patch("ai.command_run._runtime_os_id",return_value="fedora")
    def test_pass_fail_blocked_retry_two_projects_and_details(self,_probe):
        with tempfile.TemporaryDirectory() as tmp:
            db=self.fixture(Path(tmp)); identity=web.verify_init_data(signed(self.token,self.owner,int(time.time())),bot_token=self.token,allowed_user_id=self.owner)
            commands=web.list_commands(db)
            self.assertEqual({1,2},{item["project_id"] for item in commands})
            passed=web.run(db,identity,{"command":"CMD1","inputs":{},"nonce":"0123456789abcdef"})
            duplicate=web.run(db,identity,{"command":"CMD1","inputs":{},"nonce":"0123456789abcdef"})
            failed=web.run(db,identity,{"command":"CMD2","inputs":{},"nonce":"fedcba9876543210"})
            blocked=web.run(db,identity,{"command":"CMD3","inputs":{},"nonce":"aaaabbbbccccdddd"})
            confirmed=web.run(db,identity,{"command":"CMD3","inputs":{},"nonce":"1111222233334444","confirm":True})
            self.assertEqual("PASS",passed["status"]);self.assertEqual(passed["reference"],duplicate["reference"]);self.assertTrue(duplicate["duplicate"])
            self.assertEqual(("FAIL",4),(failed["status"],failed["exit_code"]))
            self.assertEqual("explicit_risk_confirmation_required",blocked["reason"]);self.assertEqual(2,confirmed["project_id"])
            detail=web.receipt(db,passed["reference"]);self.assertFalse(detail["terminal"]["available"])
            with sqlite3.connect(db) as conn:
                self.assertEqual(4,conn.execute("select count(*) from command_runs").fetchone()[0])
                self.assertEqual([],conn.execute("pragma foreign_key_check").fetchall())

    def test_invalid_payloads_fail_before_execution(self):
        identity=web.Identity(self.owner,int(time.time()),"a"*64)
        for payload in ({"command":"rm -rf","nonce":"0123456789abcdef","inputs":{}},{"command":"CMD1","nonce":"short","inputs":{}},{"command":"CMD1","nonce":"0123456789abcdef","inputs":[]}):
            with self.assertRaises(web.WebAppError): web.run(Path("missing"),identity,payload)
        with self.assertRaisesRegex(web.WebAppError,"request_json_object_required"): web.parse_json_body(b"[]")

    def test_ui_contract_uses_verified_data_and_exposes_required_flow(self):
        html=(ROOT/"tools/telegram_command_webapp_static/index.html").read_text()
        script=(ROOT/"tools/telegram_command_webapp_static/app.js").read_text()
        for marker in ('id="filter"','id="commands"','id="fields"','id="result"','id="terminal"'):
            self.assertIn(marker,html)
        for marker in ('tg.initData','filter.addEventListener("input"','runButton.disabled=true','crypto.randomUUID()','detail.ended_at||detail.requested_at','api("api/receipts/"'):
            self.assertIn(marker,script)
        name = "app." + hashlib.sha256(script.encode()).hexdigest()[:12] + ".js"
        versioned = ROOT/"tools/telegram_command_webapp_static"/name
        self.assertIn(f'src="{name}"', html)
        self.assertEqual((ROOT/"tools/telegram_command_webapp_static/app.js").read_bytes(),versioned.read_bytes())
        self.assertNotIn('initDataUnsafe',script)

    def test_deep_link_filters_exact_id_without_running(self):
        script=ROOT/"tools/telegram_command_webapp_static/app.js"
        probe=r'''const ui=require(process.argv[1]);
const commands=[{command:"CMD45",name:"A"},{command:"CMD454",name:"B",display_title:"Verifica comando bloccato",available:false,blocked_reason:"command_not_enabled"}];
process.stdout.write(JSON.stringify([
 ui.initialCommand("?cmd=cmd454"),ui.initialCommand("?cmd=run%20CMD454"),
 ui.filterCommands(commands,"CMD454"),ui.filterCommands(commands,"CMD999"),
 ui.filterCommands(commands,"Verifica comando bloccato")
]));'''
        result=json.loads(subprocess.run(["node","-e",probe,str(script)],check=True,capture_output=True,text=True).stdout)
        self.assertEqual(result[0:2],["CMD454",""])
        self.assertEqual([c["command"] for c in result[2]],["CMD454"])
        self.assertEqual(result[3],[])
        self.assertFalse(result[2][0]["available"])
        self.assertEqual(result[2][0]["blocked_reason"],"command_not_enabled")
        self.assertEqual(result[4],result[2])

    def test_video_downloader_opens_one_chat_id_field_and_ok(self):
        script=ROOT/"tools/telegram_command_webapp_static/app.js"
        probe=r'''const fs=require("fs"),vm=require("vm");
class Element {
 constructor(){this.children=[];this.listeners={};this.dataset={};this.hidden=true;this.value="";this.textContent="";this.open=false;}
 addEventListener(name,fn){this.listeners[name]=fn;}
 append(...items){this.children.push(...items);}
 replaceChildren(){this.children=[];}
 querySelectorAll(){return this.children.flatMap(c=>[c,...c.querySelectorAll()]);}
 showModal(){this.open=true;}
}
const elements=new Map(),requests=[];
const get=key=>{if(!elements.has(key))elements.set(key,new Element());return elements.get(key)};
get("#version").dataset.nv="16";
const command={command:"CMD1",display_title:"Scarica video da Telegram",project:"Downloader",name:"telegram_video_downloader",available:true,requires_confirmation:false,inputs:{properties:{chat_id:{type:"string",pattern:"^-?[1-9][0-9]{0,15}$"}},required:["chat_id"]}};
const document={querySelector:get,createElement:()=>new Element(),addEventListener:()=>{}};
const context={document,URLSearchParams,console,window:{location:{search:""},addEventListener:()=>{},Telegram:{WebApp:{initData:"fixture-only",ready(){},expand(){}}}},fetch:async(path,options)=>{requests.push([path,options]);return {ok:true,json:async()=>path==="api/version"?{nv:16}:{commands:[command]}}}};
vm.runInNewContext(fs.readFileSync(process.argv[1],"utf8"),context);
(async()=>{await new Promise(setImmediate);
const button=get("#commands").children[0].children[1].children[0];
button.listeners.click();
if(!get("#form").open||get("#fields").children.length!==1||get("#run").textContent!=="OK")throw Error("wrong prompt");
const input=get("#fields").children[0].children[1];
if(input.dataset.name!=="chat_id"||input.type!=="text"||!input.required)throw Error("wrong field");
if(requests.some(r=>r[0]==="api/run"))throw Error("opening prompt ran downloader");
process.stdout.write("video prompt verified");
})().catch(e=>{console.error(e);process.exitCode=1});'''
        result=subprocess.run(["node","-e",probe,str(script)],check=True,capture_output=True,text=True)
        self.assertEqual(result.stdout,"video prompt verified")

    def test_open_document_detects_update_without_relabelling_or_relaunch(self):
        script=ROOT/"tools/telegram_command_webapp_static/app.js"
        probe=r'''const fs=require("fs"),vm=require("vm");
class Element {
 constructor(){this.children=[];this.listeners={};this.dataset={};this.hidden=true;this.value="";this.textContent="";}
 addEventListener(name,fn){this.listeners[name]=fn;}
 append(...items){this.children.push(...items);}
 replaceChildren(){this.children=[];}
 querySelectorAll(){return this.children.flatMap(c=>[c,...c.querySelectorAll()]);}
}
const elements=new Map(),events={},requests=[];
const get=key=>{if(!elements.has(key))elements.set(key,new Element());return elements.get(key)};
get("#version").dataset.nv="16";get("#version").textContent="NV 16";
let current=16,closed=0;
const document={querySelector:get,createElement:()=>new Element(),visibilityState:"visible",addEventListener:(n,f)=>events[n]=f};
const context={document,URLSearchParams,console,window:{location:{search:""},addEventListener:()=>{},Telegram:{WebApp:{initData:"fixture-only",ready(){},expand(){},close(){closed++}}}},fetch:async(path,options)=>{requests.push([path,options]);return {ok:true,json:async()=>path==="api/version"?{nv:current}:{commands:[{command:"CMD1",display_title:"Prova",project:"Test",name:"test",available:true,inputs:{properties:{}}}]}}}};
vm.runInNewContext(fs.readFileSync(process.argv[1],"utf8"),context);
(async()=>{await new Promise(setImmediate);
const button=get("#commands").children[0].children[1].children[0];
if(button.disabled)throw Error("current document blocked");
current=17;events.visibilitychange();await new Promise(setImmediate);
if(get("#update").hidden||!button.disabled||get("#version").textContent!=="NV 16"||closed)throw Error("update lifecycle incorrect");
await button.listeners.click();
if(requests.some(r=>r[0]==="api/run"))throw Error("stale document ran command");
get("#close-update").listeners.click();
if(closed!==1||!get("#update-message").textContent.includes("NV 17"))throw Error("explicit close missing");
if(requests.filter(r=>r[0]==="api/version").length!==2)throw Error("unexpected polling");
process.stdout.write("lifecycle verified");
})().catch(e=>{console.error(e);process.exitCode=1});'''
        completed=subprocess.run(["node","-e",probe,str(script)],check=True,capture_output=True,text=True)
        self.assertEqual("lifecycle verified",completed.stdout)

    def test_catalog_declares_inert_panel_acceptance_outcomes(self):
        manifest=command_catalog.load_manifest(ROOT/"tests/fixtures/panel_commands.json")
        commands={item["key"]:item for item in manifest["commands"]}
        passed=commands["telegram_panel_acceptance_pass"]
        failed=commands["telegram_panel_acceptance_fail"]
        blocked=commands["telegram_panel_acceptance_blocked"]
        self.assertEqual(0,subprocess.run([passed["entrypoint"]],check=False).returncode)
        self.assertEqual(1,subprocess.run([failed["entrypoint"]],check=False).returncode)
        self.assertFalse(Path(blocked["entrypoint"]).exists())
        for item in (passed,failed,blocked):
            self.assertEqual(("fedora","low","read_only",{}),(item["host_scope"],item["risk"],item["idempotency"],item["input_schema"]["properties"]))

    def test_ui_routes_direct_parameter_and_confirmation_paths(self):
        script=ROOT/"tools/telegram_command_webapp_static/app.js"
        probe=r'''const ui=require(process.argv[1]);
const calls=[];
const handlers={run:(command,inputs)=>calls.push(["run",command.command,inputs]),form:(command,mode)=>calls.push(["form",command.command,mode])};
ui.dispatchInteraction({command:"CMD1",inputs:{properties:{}},requires_confirmation:false},handlers);
ui.dispatchInteraction({command:"CMD2",inputs:{properties:{count:{type:"integer"}}},requires_confirmation:false},handlers);
ui.dispatchInteraction({command:"CMD3",inputs:{properties:{}},requires_confirmation:true},handlers);
process.stdout.write(JSON.stringify(calls));'''
        completed=subprocess.run(["node","-e",probe,str(script)],check=True,capture_output=True,text=True)
        self.assertEqual([
            ["run","CMD1",{}],
            ["form","CMD2","form"],
            ["form","CMD3","confirm"],
        ],json.loads(completed.stdout))

    @mock.patch("ai.command_run._runtime_os_id",return_value="fedora")
    def test_http_endpoints_require_auth_origin_and_are_idempotent(self,_probe):
        with tempfile.TemporaryDirectory() as tmp:
            db=self.fixture(Path(tmp)); now=int(time.time()); raw=signed(self.token,self.owner,now)
            server=http_web.Server(("127.0.0.1",0),db_path=db,bot_token=self.token,allowed_user_id=self.owner,public_origin="https://example.test")
            thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
            base=f"http://127.0.0.1:{server.server_port}"
            try:
                with urllib.request.urlopen(base+"/",timeout=2) as response:
                    page=response.read()
                    self.assertIn(b"Comandi MegaVault",page)
                    self.assertIn(("NV "+(ROOT/"NV.txt").read_text().strip()).encode(),page)
                    self.assertNotIn(b"__PROJECT_NV__",page)
                with urllib.request.urlopen(base+"/app.82c839687a0f.js",timeout=2) as response:
                    self.assertEqual((ROOT/"tools/telegram_command_webapp_static/app.js").read_bytes(),response.read())
                with urllib.request.urlopen(base+"/api/version",timeout=2) as response:
                    self.assertEqual({"nv":int((ROOT/"NV.txt").read_text())},json.load(response))
                    self.assertEqual("no-store",response.headers["Cache-Control"])
                request=urllib.request.Request(base+"/api/commands",headers={"Authorization":"tma "+raw})
                with urllib.request.urlopen(request,timeout=2) as response:
                    commands = json.load(response)["commands"]
                    self.assertEqual(3, len(commands))
                    with sqlite3.connect(db) as conn:
                        titles = dict(conn.execute('select operation_id,display_title from project_operations'))
                    for command in commands:
                        self.assertEqual(titles[int(command['command'][3:])], command['display_title'])
                session=urllib.request.Request(base+"/api/session",headers={"Authorization":"tma "+raw})
                with urllib.request.urlopen(session,timeout=2) as response:
                    lifetime=json.load(response)
                    self.assertEqual(now+web.AUTH_MAX_AGE,lifetime['expires_at'])
                    self.assertTrue(0 < lifetime['expires_in_seconds'] <= web.AUTH_MAX_AGE)
                expired=urllib.request.Request(base+"/api/run",data=json.dumps({"command":"CMD1","inputs":{},"nonce":"expired0123456789"}).encode(),headers={"Authorization":"tma "+signed(self.token,self.owner,now-301),"Content-Type":"application/json","Origin":"https://example.test"})
                with self.assertRaises(urllib.error.HTTPError) as expired_error:
                    urllib.request.urlopen(expired,timeout=2)
                self.assertEqual(401,expired_error.exception.code)
                self.assertEqual('telegram_auth_expired',json.load(expired_error.exception)['reason'])
                expired_error.exception.close()
                with sqlite3.connect(db) as conn:
                    self.assertEqual(0,conn.execute('SELECT COUNT(*) FROM command_runs').fetchone()[0])
                body=json.dumps({"command":"CMD1","inputs":{},"nonce":"http0123456789ab"}).encode()
                denied=urllib.request.Request(base+"/api/run",data=body,method="POST",headers={"Authorization":"tma "+raw,"Content-Type":"application/json","Origin":"https://evil.test"})
                with self.assertRaises(urllib.error.HTTPError) as caught: urllib.request.urlopen(denied,timeout=2)
                self.assertEqual(403,caught.exception.code)
                caught.exception.close()
                allowed=urllib.request.Request(base+"/api/run",data=body,method="POST",headers={"Authorization":"tma "+raw,"Content-Type":"application/json","Origin":"https://example.test"})
                with urllib.request.urlopen(allowed,timeout=3) as response: first=json.load(response)
                with urllib.request.urlopen(allowed,timeout=3) as response: second=json.load(response)
                self.assertEqual(first["reference"],second["reference"]);self.assertTrue(second["duplicate"])
                missing=urllib.request.Request(base+"/api/commands")
                with self.assertRaises(urllib.error.HTTPError) as caught: urllib.request.urlopen(missing,timeout=2)
                self.assertEqual(401,caught.exception.code)
                caught.exception.close()
            finally:
                server.shutdown();server.server_close();thread.join(2)


if __name__ == "__main__":
    unittest.main()
