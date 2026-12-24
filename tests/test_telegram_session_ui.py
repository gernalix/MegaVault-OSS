"""Exercise the shipped UI against session expiry without browser credentials."""
import json
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

PROBE = r'''
const fs=require('fs'),vm=require('vm');
const mode=process.argv[2],elements=new Map(),requests=[],timers=new Map();let closed=0,clock=100000,id=0;
class Element{
 constructor(){this.children=[];this.listeners={};this.dataset={};this.hidden=true;this.value='';this.textContent='';this.open=false;}
 addEventListener(n,f){this.listeners[n]=f;} append(...items){this.children.push(...items);}
 replaceChildren(){this.children=[];} querySelectorAll(){return this.children.flatMap(c=>[c,...c.querySelectorAll()]);}
 scrollIntoView(){} close(){this.open=false;}
}
const get=k=>{if(!elements.has(k))elements.set(k,new Element());return elements.get(k)};
get('#version').dataset.nv='23';
const response=(value,ok=true)=>({ok,json:async()=>value});
const context={URLSearchParams,console,Date:{now:()=>clock},crypto:{randomUUID:()=> '0123456789abcdef'},
 setTimeout:(fn,delay)=>{timers.set(++id,{fn,delay});return id},clearTimeout:id=>timers.delete(id),
 document:{querySelector:get,createElement:()=>new Element(),addEventListener(){},visibilityState:'visible'},
 window:{location:{search:''},addEventListener(){},Telegram:{WebApp:{initData:'synthetic',ready(){},expand(){},close(){closed++}}}},
 fetch:async(path,options)=>{
  requests.push(path);
  if(path==='api/version')return response({nv:23});
  if(path==='api/commands')return response({session:{expires_in_seconds:10},commands:[{command:'CMD1',display_title:'Prova',project:'Test',name:'test',available:true,inputs:{properties:{}}}]});
  if(path==='api/session')return mode==='preflight-expired'?response({reason:'telegram_auth_expired'},false):response({expires_in_seconds:10});
  if(mode.startsWith('dryer-')&&(path==='api/run'||path==='api/receipts/CR1')){
   const state=mode.slice(6);
   const titles={idle:"Asciugatrice ferma",running:"Asciugatrice in funzione",unavailable:"Stato asciugatrice non disponibile"};
   return response({reference:"CR1",status:state==="unavailable"?"FAIL":"PASS",result_title:titles[state],result_note:"Nota del sensore"});
  }
  if(path==='api/run')return mode==='post-expired'?response({reason:'telegram_auth_expired'},false):response({status:'PASS',reference:'CR1'});
  if(path==='api/receipts/CR1')return mode==='receipt-expired'?response({reason:'telegram_auth_expired'},false):response({status:'PASS',reference:'CR1'});
  throw Error('unexpected request');
 }};
vm.runInNewContext(fs.readFileSync(process.argv[1],'utf8'),context);
(async()=>{
 await new Promise(setImmediate);
 const button=get('#commands').children[0].children[1].children[0];
 if(mode==='timer'){
  const timer=[...timers.values()][0];if(timer.delay!==9000)throw Error('incorrect server deadline');
  clock+=9000;timer.fn();
 }
 await button.listeners.click();
 const sends=requests.filter(x=>x==='api/run').length;
 if(mode==='timer'||mode==='preflight-expired'){if(sends!==0)throw Error('expired session launched command');}
 else if(sends!==1)throw Error('command missing or duplicated');
 if(mode.startsWith('dryer-')){
  const title={"dryer-idle":"Asciugatrice ferma","dryer-running":"Asciugatrice in funzione","dryer-unavailable":"Stato asciugatrice non disponibile"}[mode];
  if(get('#result-title').textContent!==title+" — CR1")throw Error("missing state title");
  if(get('#result-message').textContent!=="Nota del sensore")throw Error("missing state note");
  if(JSON.parse(get('#terminal').textContent).reference!=="CR1")throw Error("wrong receipt");
 }
 if(mode==='success'||mode.startsWith('dryer-')){
  if(button.disabled||get('#session').hidden!==true)throw Error('valid session blocked');
 }else{
  if(!button.disabled||get('#session').hidden)throw Error('expired session still clickable');
  if(!get('#state').textContent.includes('Sessione scaduta'))throw Error('missing recovery instruction');
  get('#close-session').listeners.click();if(closed!==1)throw Error('close action failed');
 }
 if(mode==='receipt-expired'&&!get('#result-title').textContent.includes('PASS'))throw Error('accepted command result overwritten');
 if(mode==='post-expired'&&!get('#result-message').textContent.includes('Sessione Telegram scaduta'))throw Error('raw error exposed');
 if(get('#state').textContent.includes('Esecuzione'))throw Error('spinner never cleared');
 process.stdout.write(JSON.stringify({mode,sends}));
})().catch(e=>{console.error(e);process.exitCode=1});
'''

class SessionUiTests(unittest.TestCase):
    def test_expiry_before_during_and_after_submission(self):
        for mode in ('timer', 'preflight-expired', 'post-expired', 'receipt-expired', 'success',
                     'dryer-idle', 'dryer-running', 'dryer-unavailable'):
            with self.subTest(mode=mode):
                run=subprocess.run(['node','-e',PROBE,str(ROOT/'tools/telegram_command_webapp_static/app.js'),mode],
                                   capture_output=True,text=True,check=True,timeout=10)
                self.assertEqual(json.loads(run.stdout)['mode'],mode)
