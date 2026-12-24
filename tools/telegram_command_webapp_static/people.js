"use strict";
const tg=window.Telegram&&window.Telegram.WebApp, get=id=>document.getElementById(id);
const selected=new Set();let data={people:[],chats:[]},pending=null,busy=false,next=null,historyGeneration=0;
const sourceNames={whatsapp:"WhatsApp",telegram:"Telegram",sms:"SMS/MMS",profile_chat:"Chat profilo"};
function sourceName(platform) {
 return Object.hasOwn(sourceNames, platform) ? sourceNames[platform] : "Archivio locale";
}
function node(tag,text){const el=document.createElement(tag);if(text!==undefined)el.textContent=String(text);return el;}
function personName(id){return data.people.find(p=>p.id===id)?.name||"Da associare";}
function status(message){get("state").textContent=message;}
function dateLabel(value){return !value?"Data sconosciuta":value.length===10?new Date(value+"T12:00:00").toLocaleDateString()+" (ora non disponibile)":new Date(value).toLocaleString();}
async function api(payload){
 const response=await fetch("api/people",{method:payload?"POST":"GET",cache:"no-store",headers:{Authorization:"tma "+(tg?tg.initData:""),...(payload?{"Content-Type":"application/json"}:{})},...(payload?{body:JSON.stringify(payload)}:{})});
 const body=await response.json();if(!response.ok)throw Error(response.status===401?"Sessione scaduta: chiudi e riapri la mini app dal bot.":body.reason||"Richiesta fallita");return body;
}
function buttons(){for(const id of ["assign","detach","refresh","save"])get(id).disabled=busy;}
function render(){
 const query=get("search").value.trim().toLocaleLowerCase();get("chats").replaceChildren();
 for(const c of data.chats){
  if(get("unlinked").checked&&c.person_id)continue;
  if(![c.label,sourceName(c.platform),personName(c.person_id)].join(" ").toLocaleLowerCase().includes(query))continue;
  const label=node("label"),box=node("input");box.type="checkbox";box.checked=selected.has(c.id);
  if(c.platform==="sms"&&c.external.startsWith("group:"))box.disabled=true;
  box.addEventListener("change",()=>{if(box.checked)selected.add(c.id);else selected.delete(c.id);selection();});
  const description=node("span",`${sourceName(c.platform)} · ${c.label} · ${c.message_count} messaggi · ${personName(c.person_id)}`);
  if(c.latest_text)description.append(node("small",c.latest_text));
  label.append(box,description);
  const p=node("p");p.append(label);get("chats").append(p);
 }
 selection();
}
function selection(){get("selection").textContent=`${selected.size} chat selezionate (anche se nascoste dal filtro).`;}
async function load(){
 data=await api();const ids=new Set(data.chats.map(c=>c.id));for(const id of selected)if(!ids.has(id))selected.delete(id);
 for(const id of ["person","history-person"]){const el=get(id),old=el.value;el.replaceChildren(node("option","Scegli…"));el.children[0].value="";for(const p of data.people){const o=node("option",p.name);o.value=p.id;el.append(o);}el.value=old;}
 get("sources").textContent=data.sources.map(s=>`${sourceName(s.platform)}: ${{available:"archivio collegato",unavailable:"archivio non disponibile, dati precedenti conservati",not_connected:"da collegare",partial:"archivio parziale"}[s.status]||s.status}`).join(" · ");
 const acquisition=(data.acquisition||[]).map(s=>`${sourceName(s.platform)}: ${s.status==="success"?"acquisizione riuscita":s.status==="partial"?"acquisizione parziale":"acquisizione in attesa"} · ${new Date(s.checked_at*1000).toLocaleString()}`).join(" · ");
 if(acquisition)get("sources").append(node("p",acquisition));render();
}
function prepare(detach){
 if(busy)return;const choices=data.chats.filter(c=>selected.has(c.id));if(!choices.length){status("Seleziona almeno una chat.");return;}
 const person=get("person").value,name=get("name").value.trim();
 if(!detach&&Boolean(person)===Boolean(name)){status("Scegli una persona esistente oppure scrivi un nuovo nome.");return;}
 pending={action:"assign",chats:choices.map(c=>({id:c.id,revision:c.revision})),...(detach?{detach:true}:person?{person_id:person}:{name})};
 get("preview").textContent=detach?"Le chat selezionate torneranno da associare. I messaggi resteranno nell’archivio.":`Associa a ${name||personName(person)}. Le eventuali associazioni precedenti saranno sostituite.`;
 get("preview-chats").replaceChildren(...choices.map(c=>node("p",`${sourceName(c.platform)} · ${c.label} · prima: ${personName(c.person_id)}`)));get("confirm").showModal();
}
async function history(append=false){
 const person=get("history-person").value,generation=++historyGeneration;if(!append)get("history").replaceChildren();get("more").hidden=true;if(!person)return;
 try{const result=await api({action:"timeline",person_id:person,offset:append?next:0});if(generation!==historyGeneration)return;
 for(const m of result.messages){const article=node("article");article.append(node("p",`${dateLabel(m.at)} · ${sourceName(m.platform)} · ${m.label} · ${m.sender||"Mittente sconosciuto"}`));const text=node("p",m.text||"[Messaggio senza testo]");text.style.whiteSpace="pre-wrap";article.append(text);if(JSON.parse(m.media_json).length)article.append(node("p","Allegati presenti nell’archivio di origine (disponibilità non verificata)."));get("history").append(article);}
 if(!append&&!result.messages.length)get("history").append(node("p","Nessun messaggio archiviato per questa persona."));next=result.next_offset;get("more").hidden=next===null;
 }catch(e){status(e.message);}
}
get("search").addEventListener("input",render);get("unlinked").addEventListener("change",render);
get("assign").addEventListener("click",()=>prepare(false));get("detach").addEventListener("click",()=>prepare(true));
get("cancel").addEventListener("click",()=>{pending=null;get("confirm").close();});
get("confirm").querySelector("form").addEventListener("submit",async event=>{event.preventDefault();if(!pending||busy)return;busy=true;buttons();status("Salvataggio…");
 try{const result=await api(pending);selected.clear();get("name").value="";pending=null;get("confirm").close();await load();if(result.person_id)get("history-person").value=result.person_id;await history();status("Associazioni salvate.");}
 catch(e){status(e.message);get("confirm").close();pending=null;await load().catch(()=>{});}
 finally{busy=false;buttons();}
});
get("refresh").addEventListener("click",async()=>{if(busy)return;busy=true;buttons();status("Aggiornamento dagli archivi…");try{await api({action:"refresh"});await load();await history();status("Archivi riletti. Controlla lo stato delle singole piattaforme.");}catch(e){status(e.message);}finally{busy=false;buttons();}});
get("history-person").addEventListener("change",()=>history());get("more").addEventListener("click",()=>history(true));
if(tg&&tg.initData){tg.ready();tg.expand();load().then(()=>status("Seleziona le chat e scegli a chi appartengono.")).catch(e=>status(e.message));}else{busy=true;buttons();}
