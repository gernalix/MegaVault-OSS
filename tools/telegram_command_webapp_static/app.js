"use strict";
function initialCommand(search){const value=new URLSearchParams(search).get("cmd")||"";return /^CMD[1-9][0-9]*$/i.test(value)?value.toUpperCase():"";}
function filterCommands(commands,term){const needle=term.trim().toLocaleLowerCase();if(/^CMD[1-9][0-9]*$/i.test(needle))return commands.filter(c=>c.command.toLocaleLowerCase()===needle);return commands.filter(c=>[c.command,c.project,c.display_title,c.name,c.description].join(" ").toLocaleLowerCase().includes(needle));}
function interactionMode(command){if(command.requires_confirmation)return "confirm";return Object.keys(((command.inputs||{}).properties)||{}).length?"form":"direct";}
function dispatchInteraction(command,handlers){const mode=interactionMode(command);return mode==="direct"?handlers.run(command,{}):handlers.form(command,mode);}
if(typeof module!=="undefined"&&module.exports){module.exports={interactionMode,dispatchInteraction,initialCommand,filterCommands};}else{
const tg=window.Telegram&&window.Telegram.WebApp;
const state=document.querySelector("#state"), groups=document.querySelector("#commands"), filter=document.querySelector("#filter");
const dialog=document.querySelector("#form"), fields=document.querySelector("#fields"), risk=document.querySelector("#risk"), runButton=document.querySelector("#run");
let commands=[], selected=null, running=false, outdated=false, sessionExpired=false;
let sessionDeadline=Infinity, sessionTimer=null;
function expireSession(){sessionExpired=true;document.querySelector("#session").hidden=false;state.textContent="Sessione scaduta: riapri Comandi dal bot.";state.className="offline";for(const button of groups.querySelectorAll("button"))button.disabled=true;runButton.disabled=true;}
function scheduleSession(session){if(!session||!Number.isFinite(session.expires_in_seconds))return;if(sessionTimer!==null)clearTimeout(sessionTimer);const remaining=Math.max(0,session.expires_in_seconds*1000-1000);sessionDeadline=Date.now()+remaining;if(remaining===0){expireSession();return}sessionTimer=setTimeout(expireSession,remaining);}
function checkSession(){if(sessionExpired||Date.now()>=sessionDeadline){expireSession();return false}return true;}
function reasonText(reason){return reason==="telegram_auth_expired"?"Sessione Telegram scaduta. Chiudi il pannello e riapri Comandi dal bot.":reason;}
document.querySelector("#close-session").addEventListener("click",()=>{if(tg)tg.close()});
const loadedNV=Number(document.querySelector("#version").dataset.nv);
async function checkVersion(){try{const response=await fetch("api/version",{cache:"no-store"});if(!response.ok)return;const current=(await response.json()).nv;if(!Number.isSafeInteger(current)||current<1||current===loadedNV)return;outdated=true;document.querySelector("#update-message").textContent=`È disponibile NV ${current}. Questo documento è ancora NV ${loadedNV}. Chiudi il pannello con il pulsante qui sotto, poi apri Comandi nel bot per caricare versione e sessione nuove. NV indica la versione, non un comando.`;document.querySelector("#update").hidden=false;for(const button of groups.querySelectorAll("button"))button.disabled=true;runButton.disabled=true;}catch(_error){/* Keep the loaded badge honest; no unverified update claim. */}}
document.querySelector("#close-update").addEventListener("click",()=>{if(tg)tg.close()});
document.addEventListener("visibilitychange",()=>{if(document.visibilityState==="visible"){checkSession();checkVersion()}});
filter.value=initialCommand(window.location.search);
function auth(){return {"Authorization":"tma "+(tg?tg.initData:"")};}
async function api(path,options={}){const headers={...auth(),...(options.headers||{})};const response=await fetch(path,{...options,headers});const body=await response.json().catch(()=>({status:"BLOCKED",reason:"invalid_server_response"}));if(!response.ok){if(body.reason==="telegram_auth_expired")expireSession();throw body;}return body;}
function label(text){return String(text||"").replaceAll("_"," ");}
function render(){const term=filter.value.trim().toLocaleLowerCase();groups.replaceChildren();const visible=filterCommands(commands,term);const byProject=Map.groupBy?Map.groupBy(visible,c=>c.project):visible.reduce((m,c)=>(m.set(c.project,[...(m.get(c.project)||[]),c]),m),new Map());for(const [project,items] of byProject){const section=document.createElement("section");section.className="group";const h=document.createElement("h2");h.textContent=project;const grid=document.createElement("div");grid.className="grid";for(const command of items){const b=document.createElement("button");b.className="command";b.disabled=outdated||sessionExpired||!command.available;b.dataset.command=command.command;b.textContent=command.display_title;const small=document.createElement("small");small.textContent=`${command.command} · ${command.name} · ${command.available?command.risk:"BLOCKED: "+command.blocked_reason}`;b.append(small);b.addEventListener("click",()=>dispatchInteraction(command,{run:(item,input)=>runCommand(item,input,b),form:openForm}));grid.append(b)}section.append(h,grid);groups.append(section)}if(sessionExpired){expireSession();return}state.textContent=visible.length?`${visible.length} comandi`:term?`Nessun comando corrispondente a “${filter.value.trim()}” nel catalogo aggiornato. Cancella il filtro per vedere tutti i comandi.`:"Il catalogo non contiene comandi disponibili.";}
function openForm(command){selected=command;runButton.textContent=command.name==="telegram_video_downloader"?"OK":"Esegui";document.querySelector("#form-title").textContent=`${command.display_title} — ${command.command}`;fields.replaceChildren();const schema=command.inputs||{properties:{},required:[]};for(const [name,spec] of Object.entries(schema.properties||{})){const l=document.createElement("label"),s=document.createElement("span"),input=document.createElement(spec.type==="enum"?"select":"input");s.textContent=name;if(spec.type==="enum")for(const value of spec.enum||[]){const o=document.createElement("option");o.value=JSON.stringify(value);o.textContent=String(value);input.append(o)}else{input.type=spec.type==="boolean"?"checkbox":spec.type==="integer"||spec.type==="number"?"number":"text";if(spec.minimum!==undefined)input.min=spec.minimum;if(spec.maximum!==undefined)input.max=spec.maximum;if((schema.required||[]).includes(name))input.required=true}input.dataset.name=name;input.dataset.type=spec.type;l.append(s,input);fields.append(l)}risk.hidden=!command.requires_confirmation;risk.textContent=command.requires_confirmation?`Conferma richiesta: ${command.risk}, ${command.idempotency}.`:"";dialog.showModal();}
function values(){const out={};for(const input of fields.querySelectorAll("input,select")){const type=input.dataset.type;if(type==="boolean")out[input.dataset.name]=input.checked;else if(input.value!=="")out[input.dataset.name]=type==="integer"?Number.parseInt(input.value,10):type==="number"?Number(input.value):type==="enum"?JSON.parse(input.value):input.value}return out;}
async function runCommand(command,inputs,trigger){if(running||outdated||!checkSession())return;running=true;runButton.disabled=true;if(trigger)trigger.disabled=true;state.textContent="Esecuzione…";try{scheduleSession(await api("api/session"));if(!checkSession())throw {reason:"telegram_auth_expired"};const payload={command:command.command,inputs,confirm:command.requires_confirmation,nonce:crypto.randomUUID().replaceAll("-","")};const result=await api("api/run",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(payload)});if(dialog.open)dialog.close();await showResult({...result,display_title:command.display_title})}catch(error){if(dialog.open)dialog.close();await showResult({display_title:command.display_title,status:"BLOCKED",reason:error.reason||"offline_or_unavailable"})}finally{running=false;runButton.disabled=outdated||sessionExpired;if(trigger)trigger.disabled=outdated||sessionExpired||!command.available;if(!sessionExpired&&!outdated)state.textContent="Esito della richiesta disponibile qui sotto."}}
async function execute(event){event.preventDefault();if(!selected)return;await runCommand(selected,values());}
async function showResult(result){
  const box=document.querySelector("#result");box.hidden=false;
  let detail=result;
  const activeReference=typeof result.reason==="string"&&result.reason.match(/^target_busy:(CR[1-9][0-9]*)$/);
  const reference=activeReference?activeReference[1]:result.reference;
  function renderResult(detail){
    const title=detail.result_title||((detail.display_title||result.display_title||"Comando registrato")+" — "+(detail.status||"BLOCKED"));
    document.querySelector("#result-title").textContent=title+(detail.reference?" — "+detail.reference:"");
    const stamp=detail.ended_at||detail.requested_at||"";
    const message=detail.status==="RUNNING"?"Esecuzione su Fedora in corso…":detail.result_note||reasonText(detail.reason)||detail.display_title||detail.command_key||"Operazione conclusa";
    document.querySelector("#result-message").textContent=[stamp,message].filter(Boolean).join(" — ");
    document.querySelector("#terminal").textContent=JSON.stringify(detail,null,2);box.scrollIntoView({behavior:"smooth"});
  }
  if(result.result_title)renderResult(result);
  while(true){
    if(reference)try{detail=await api("api/receipts/"+reference)}catch(_error){if(detail.status==="RUNNING")break;}
    renderResult(detail);
    if(detail.status!=="RUNNING"||!checkSession())break;
    await new Promise(resolve=>setTimeout(resolve,2000));
  }
}
filter.addEventListener("input",render);document.querySelector("#form form").addEventListener("submit",execute);document.querySelector("#cancel").addEventListener("click",()=>dialog.close());document.querySelector("#copy").addEventListener("click",()=>navigator.clipboard.writeText(document.querySelector("#terminal").textContent));
window.addEventListener("offline",()=>{state.textContent="BLOCKED — connessione assente";state.className="offline"});
async function boot(){if(!tg||!tg.initData){state.textContent="BLOCKED — apri questa pagina dal bot Telegram autorizzato";state.className="offline";return}tg.ready();tg.expand();await checkVersion();try{const data=await api("api/commands");commands=data.commands;scheduleSession(data.session);render()}catch(error){state.textContent=error.reason==="telegram_auth_expired"?"Sessione scaduta: chiudi il pannello e riaprilo dal pulsante del bot. Il catalogo non è stato caricato.":"Catalogo non caricato — "+(error.reason||"autenticazione non disponibile");state.className="offline"}}
boot();
}
