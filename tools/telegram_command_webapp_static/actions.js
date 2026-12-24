"use strict";
function selectActions(data, filters) {
  let repos=data.repositories.filter(r=>(!filters.repo||r.repo.toLowerCase().includes(filters.repo.toLowerCase()))&&(!filters.project||String(r.project_id)===filters.project)&&(!filters.status||r.effective_status===filters.status));
  const ids=new Set(repos.map(r=>r.repo_id));
  const actions=data.actions.filter(a=>ids.has(a.repo_id)&&(!filters.kind||a.kind===filters.kind)&&(!filters.credit||a.credit_blocked)&&(!filters.conclusion||a.conclusion===filters.conclusion));
  if(filters.credit){const visible=new Set(actions.map(a=>a.repo_id));repos=repos.filter(r=>visible.has(r.repo_id));}
  return {repos,actions};
}
if(typeof module!=="undefined"&&module.exports){module.exports={selectActions};}else{
const tg=window.Telegram&&window.Telegram.WebApp, get=id=>document.getElementById(id);
let data=null;
function node(tag,text){const n=document.createElement(tag);if(text!==undefined)n.textContent=String(text);return n;}
function link(url,text){const a=node("a",text);if(/^https:\/\/(github\.com|api\.github\.com)\//.test(url||"")){a.href=url;a.target="_blank";a.rel="noopener noreferrer";}return a;}
async function api(path){const response=await fetch(path,{cache:"no-store",headers:{Authorization:"tma "+(tg?tg.initData:"")}});const body=await response.json();if(!response.ok)throw Error(body.reason||"lettura fallita");return body;}
function render(){if(!data)return;const filtered=selectActions(data,{repo:get("repo").value,project:get("project").value,status:get("status").value,kind:get("kind").value,credit:get("credit").checked,conclusion:get("conclusion").value});
get("repositories").replaceChildren();const counts={};for(const r of filtered.repos)counts[r.effective_status]=(counts[r.effective_status]||0)+1;
get("counts").textContent=`${filtered.repos.length} repository · ${filtered.actions.length} dettagli · `+Object.entries(counts).map(([k,v])=>`${k}: ${v}`).join(" · ");
for(const r of filtered.repos){const section=node("section");section.className="group";const title=node("h2");title.append(link(r.url,r.repo));section.append(title,node("p",`${r.effective_status} · project_id ${r.project_id??"non associato"} · copertura ${r.coverage} · ${r.archived?"archiviato · ":""}osservato ${r.observed_at}${r.stale?" · STANTIO":""}`));
if(r.metadata.protection_coverage==="unknown")section.append(node("p","Required checks/protezioni: unknown (permessi GitHub insufficienti)."));
for(const a of filtered.actions.filter(a=>a.repo_id===r.repo_id)){const d=node("details"),s=node("summary");s.textContent=`${a.kind} · ${a.name} · ${a.status||"unknown"}/${a.conclusion||"—"}${a.credit_blocked?" · BLOCCO BILLING/CREDITI CONFERMATO":""}${a.recovery_required?" · da valutare per recupero":""}`;d.append(s,link(a.url,"Apri su GitHub"),node("p",`Causa: ${a.cause} · verificato ${a.observed_at}`));if(a.evidence_url)d.append(link(a.evidence_url,"Evidenza GitHub del blocco"));
for(const result of a.local_results||[])d.append(node("p",`${result.result} · head ${result.head_sha} · ${result.observed_at} · ${result.evidence_uri} · chat ${result.chat_id} · P${result.prompt_id}`));
const detail=node("pre",JSON.stringify(a.details,null,2));d.append(detail);section.append(d);}get("repositories").append(section);}
get("unknown").textContent=JSON.stringify({projects:data.projects.filter(p=>p.git_actions_status==="unknown"),inventory_gaps:data.inventory_gaps},null,2);
get("state").textContent=`Snapshot locale: ${new Date().toLocaleString()} · TTL osservazioni ${data.ttl_seconds/3600}h; running ${data.running_ttl_seconds/3600}h. Refresh GitHub tramite timer Git esistente, a lotti. Rileggere non esegue workflow.`;
}
async function load(){get("state").textContent="Lettura…";try{data=await api("api/git-actions");render();}catch(e){get("state").textContent="Unknown — "+e.message;}}
for(const id of ["repo","project","status","kind","credit","conclusion"])get(id).addEventListener("input",render);
get("reload").addEventListener("click",load);
get("queue-load").addEventListener("click",async()=>{get("queue").replaceChildren();try{const q=await api("api/git-actions/integrations");get("queue").append(node("p",`${q.coverage} · ${q.observed_at||"unknown"}`));for(const t of q.tasks){const p=node("p");p.append(link(t.pr_url,t.repo+" · "+t.task_id),node("span"," · "+(t.integration_reason||t.integration_state||"unknown")));get("queue").append(p);}}catch(e){get("queue").textContent="Unknown — "+e.message;}});
if(!tg||!tg.initData)get("state").textContent="Apri dal bot Telegram autorizzato; nessun dato privato è stato caricato.";else{tg.ready();tg.expand();load();}
}
