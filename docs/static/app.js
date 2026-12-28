"use strict";
const $=id=>document.getElementById(id);
const esc=(s)=>String(s??"").replace(/[&<>"']/g,ch=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[ch]));
const csrf=document.querySelector('meta[name="pv-csrf"]').content;
const state={tools:[],ports:[],target:null,system:null,purpose:"all",selected:null,profile:null,job:null,result:null,tab:"results",online:false,history:[],muted:false};
async function api(path,data){
  const r=await fetch("/api/"+path,data===undefined?{cache:"no-store"}:{method:"POST",headers:{"Content-Type":"application/json","X-PV-CSRF":csrf},body:JSON.stringify(data)});
  const o=await r.json();if(!r.ok)throw new Error(o.error||"Request failed");return o;
}
let toastTimer;function toast(message,error=false){$("toast").textContent=message;$("toast").className="toast"+(error?" error":"");clearTimeout(toastTimer);toastTimer=setTimeout(()=>$("toast").classList.add("hidden"),5000);}
function profileError(message){const box=$("profileError");box.textContent=message;box.classList.toggle("hidden",!message);if(message)box.focus({preventScroll:true})}
function fail(e){const message=e.message||String(e);if($("profileDialog").open)profileError(message);else toast(message,true)}
function show(id){$(id).classList.remove("hidden")} function hide(id){$(id).classList.add("hidden")}
const phases=[
{duration:30,name:"Introducing PentestCraft",html:'<div class="intro-copy center"><div class="approved-logo intro-logo" role="img" aria-label="PentestCraft logo"></div><h1>Discover. Analyze. Secure.</h1><p>PentestCraft helps students and professionals build practical skills in cybersecurity, ethical hacking, penetration testing and network defense through hands-on learning.</p><p class="tagline">Learn. Practice. Defend.</p><a href="https://pentestcraft.org" target="_blank" rel="noreferrer">pentestcraft.org ↗</a></div>'},
{duration:30,name:"Meet the developer",html:'<img class="intro-portrait" src="/static/assets/developer.webp" alt="Farakh Fareed"><div class="intro-copy"><div class="eyebrow">DEVELOPER · CYBERSECURITY TRAINER</div><h1>Farakh <span class="red">Fareed</span></h1><p>Cybersecurity professional and trainer. PentestCraft’s published profile describes over five years of experience in ethical hacking, cybersecurity and information security, with a focus on practical training and vulnerability assessment.</p><p class="tagline">Building practical cybersecurity skills.</p><a href="https://pentestcraft.org/penetration-testing/" target="_blank" rel="noreferrer">Official trainer profile ↗</a></div>'},
{duration:10,name:"Legal & educational use",html:'<div class="intro-copy center"><div class="eyebrow">AUTHORIZED USE ONLY</div><h1><span class="amber">⚠</span> Disclaimer</h1><p>Only for educational purposes and authorized security assessments. Use PentVectis solely on systems you own or have explicit permission to assess. Review every result before drawing security conclusions.</p><p class="tagline">© 2026 PentestCraft. All rights reserved for PentVectis branding and original application.</p><p>Third-party tools remain subject to their respective licenses.</p></div>'}
];
let phase=-1,started=performance.now(),introDone=false;
function startupTick(){
  const sec=(performance.now()-started)/1000;
  if(sec>=70){if(!introDone){introDone=true;clearInterval(introTimer);$("introAudio").pause();hide("startup");show("login");checkLoginNetwork();}return;}
  const i=sec<30?0:sec<60?1:2,base=i===0?0:i===1?30:60,p=phases[i];
  if(phase!==i){phase=i;$("introStage").innerHTML=p.html;$("phaseName").textContent=p.name;$("phaseNumber").textContent="0"+(i+1)+" / 03";}
  $("remaining").textContent=Math.ceil(p.duration-(sec-base))+" seconds";
  $("introProgress").style.width=Math.min(100,(sec-base)/p.duration*100)+"%";
}
const introTimer=setInterval(startupTick,100);startupTick();
$("introAudio").volume=.95;$("eagleAudio").volume=1.0;
$("introAudio").play().catch(()=>{$("soundToggle").textContent="▶ Enable sound"});
$("soundToggle").onclick=()=>{if($("introAudio").paused){state.muted=false;$("introAudio").play().catch(fail);$("soundToggle").textContent="🔊 Sound";}else{state.muted=true;$("introAudio").pause();$("soundToggle").textContent="🔇 Muted";}};
async function checkLoginNetwork(){
  $("loginButton").disabled=true;$("loginNet").textContent="Checking internet…";$("loginNet").className="net-pill";
  try{const x=await api("connectivity",{});$("loginNet").textContent=x.online?"● Internet connected":"○ Internet unavailable · Sign-in blocked";$("loginNet").classList.toggle("online",x.online);$("loginButton").disabled=!x.online;if(!x.online)setTimeout(()=>{if(!$("login").classList.contains("hidden"))checkLoginNetwork()},6000);}
  catch(e){$("loginNet").textContent="Could not check internet";$("loginMsg").textContent=e.message;setTimeout(()=>{if(!$("login").classList.contains("hidden"))checkLoginNetwork()},6000);}
}
$("loginForm").onsubmit=async e=>{e.preventDefault();$("loginButton").disabled=true;$("loginMsg").textContent="Checking credentials and internet…";try{
  await api("login",{username:$("user").value,password:$("pass").value,accepted:$("accepted").checked});$("pass").value="";await loadDashboard();hide("login");show("workspace");if(!state.muted)$("eagleAudio").play().catch(()=>{});$("dashboardAudio").checked=!state.muted;
}catch(e){$("loginMsg").textContent=e.message;$("loginButton").disabled=false;}};
const purposes=[
["host","▱","Host Discovery","#7ae83b"],["port","▤","Port & Service","#249cfe"],["web","◎","Web & TLS","#ffb44d"],["vuln","⛨","Vulnerability","#c17af7"],["diagnostics","⌁","Diagnostics","#17dbd6"],["firewall","⛨","Firewall Verification","#8bea35"],["all","▦","All Tools","#1cdbfc"]];
function renderPurposes(){$("purposes").innerHTML=purposes.map(([id,icon,label,color])=>'<button class="purpose '+(id===state.purpose?"active":"")+'" data-purpose="'+id+'" style="--tone:'+color+'"><span>'+icon+'</span>'+label+'</button>').join("");$("purposes").querySelectorAll("button").forEach(b=>b.onclick=()=>{state.purpose=b.dataset.purpose;if(!visibleTools().some(t=>t.id===state.selected))state.selected=null;renderPurposes();renderTools();});}
function visibleTools(){return state.tools.filter(t=>state.purpose==="all"||t.purposes.includes(state.purpose))}
function statusLabel(t){return '<span class="status '+(t.status==="Missing"?"missing":t.status==="Built-in"?"built":"ok")+'">'+(t.status==="Missing"?"! ":"✓ ")+esc(t.status)+'</span>'}
function renderTools(){const ts=visibleTools();$("toolCount").textContent=ts.length+" tools";$("tools").innerHTML=ts.map(t=>'<div class="tool-row '+(t.id===state.selected?"chosen":"")+'" data-tool="'+esc(t.id)+'" tabindex="0" role="button" aria-label="Select '+esc(t.name)+'"><span class="tool-icon '+esc(t.color)+'">'+esc(t.icon)+'</span><span class="tool-name" title="'+esc(t.name)+'">'+esc(t.name)+'</span>'+statusLabel(t)+'<button data-open="'+esc(t.id)+'">↗ Open</button>'+(t.status==="Missing"?'<button class="install" data-install="'+esc(t.id)+'">Install</button>':"")+'</div>').join("");
$("tools").querySelectorAll(".tool-row").forEach(r=>{r.onclick=e=>{if(e.target.closest("button"))return;state.selected=r.dataset.tool;renderTools();};r.onkeydown=e=>{if(e.target===r&&(e.key==="Enter"||e.key===" ")){e.preventDefault();state.selected=r.dataset.tool;openProfile(r.dataset.tool);}}});$("tools").querySelectorAll("[data-open]").forEach(b=>b.onclick=()=>openProfile(b.dataset.open));$("tools").querySelectorAll("[data-install]").forEach(b=>b.onclick=()=>install(b.dataset.install));}
function targetLabel(t){return t?.value||t?.host||t?.ip||"Not selected"}
function targetKind(value){return /^https?:\/\//i.test(value)?"URL":(/^\d{1,3}(?:\.\d{1,3}){3}$/.test(value)||value.includes(":"))?"IP":"Hostname"}
function renderTargetNote(){const t=state.target;
 $("targetNote").textContent=t?"✓ "+targetLabel(t)+(t.verified_lab?" · Verified lab / dedicated server":t.lab?" · Local lab":t.public_web?" · Website checks on 80/443":" · Passive lookup / report review"):"Enter an IP, hostname or URL.";
 $("targetNote").style.color=t?"#76e7a0":"";
 const eligible=!!(t?.public&&t.addresses?.length===1&&/^\d+\.\d+\.\d+\.\d+$/.test(t.ip));
 $("peerPanel").classList.toggle("hidden",!eligible&&!t?.verified_lab);
 $("peerBegin").classList.toggle("hidden",!eligible);$("peerRemote").classList.toggle("hidden",!eligible);$("peerRevoke").classList.toggle("hidden",!t?.verified_lab);
 $("peerHint").textContent=t?.verified_lab?"Lab peer verified for this session. Keep the verification helper running.":"Using a globally numbered lab or a dedicated public server you control? Verify that exact host to access supported lab profiles.";
 hide("peerSetup");$("peerMessage").textContent="";
}
function refreshTargetUI(){state.purpose="all";state.selected=null;renderTargetNote();renderSystem();renderPurposes();renderTools()}
$("peerBegin").onclick=()=>beginPeer(false);$("peerRemote").onclick=()=>{if(confirm("I control this dedicated host and am authorized to assess all selected services. This is not shared hosting or a third-party machine."))beginPeer(true)};
async function beginPeer(remote){
 $("peerMessage").textContent="Checking directly attached route…";$("peerBegin").disabled=true;
 try{const x=await api("peer/begin",{remote,dedicated_authorized:remote});
  $("peerCommand").textContent=x.remote?"python3 lab_peer.py --bind SERVER_INTERFACE_IP --target "+x.ip+" --allow CLIENT_EGRESS_IP --code "+x.code:"python lab_peer.py --bind "+x.ip+" --allow "+x.source+" --code "+x.code;
  show("peerSetup");$("peerMessage").textContent="Verification code generated. Run the helper within 10 minutes.";
 }catch(e){$("peerMessage").textContent=e.message;hide("peerSetup")}
 finally{$("peerBegin").disabled=false}
}
$("peerConfirm").onclick=async()=>{$("peerConfirm").disabled=true;$("peerMessage").textContent="Verifying lab host…";
 try{state.target=await api("peer/confirm",{});refreshTargetUI();$("peerMessage").textContent="Lab peer verified. Open Nmap or another lab tool to select supported profiles."}
 catch(e){$("peerMessage").textContent=e.message}finally{$("peerConfirm").disabled=false}
};
$("peerRevoke").onclick=async()=>{try{state.target=(await api("peer/revoke",{})).target;refreshTargetUI();$("peerMessage").textContent="Lab pairing ended."}catch(e){$("peerMessage").textContent=e.message}};

function resolvedLabel(r){return r?.resolved_ip&&r.resolved_ip!==r.target?" · Resolved IP: "+r.resolved_ip:""}
$("setTarget").onclick=async()=>{try{const value=$("targetInput").value.trim();const kind=targetKind(value);
document.querySelector('input[name="kind"][value="'+kind+'"]').checked=true;state.target=await api("target",{value,kind});refreshTargetUI();}catch(e){state.target=null;renderTargetNote();$("targetNote").textContent=e.message;$("targetNote").style.color="#ff8298";renderSystem();fail(e);}};
$("targetInput").onkeydown=e=>{if(e.key==="Enter")$("setTarget").click()};
function bytes(n){return (n/1073741824).toFixed(1)}
function sysRow(icon,color,label,value,meter,extra=""){return '<div class="sys-row '+extra+'"><span class="'+color+'">'+icon+'</span><span class="sys-label">'+label+'</span><span class="sys-value">'+esc(value)+'</span>'+(meter!==undefined?'<div class="meter"><span style="width:'+Math.min(100,Math.max(0,meter))+'%;background:var(--'+color+')"></span></div>':"")+'</div>'}
function renderSystem(){const s=state.system;if(!s)return;$("systemRows").innerHTML=[
sysRow("▣","purple","Hostname",s.hostname),sysRow("♟","green","Username",s.username),sysRow("▦","amber","CPU",s.cpu+" cores"),
sysRow("▤","green","RAM",bytes(s.ram[0])+" / "+bytes(s.ram[1])+" GB",s.ram[1]?s.ram[0]/s.ram[1]*100:0),sysRow("▱","cyan","Hard Disk",bytes(s.disk[0])+" / "+bytes(s.disk[1])+" GB",s.disk[1]?s.disk[0]/s.disk[1]*100:0),
sysRow("🐧","amber","Kernel",s.kernel),sysRow("⌘","blue","Own System IPs",s.ips.join(" / ")||"Unavailable"),sysRow("◎",state.online?"green":"amber","Internet",state.online?"Connected":"Unavailable"),sysRow("◎","purple","Selected Target",targetLabel(state.target),undefined,"target"),sysRow("⌘","blue","Resolved Target IP",state.target?.ip||"—")].join("");}
async function loadDashboard(){const x=await api("dashboard");Object.assign(state,{tools:x.tools,ports:x.ports,system:x.system,target:x.target,online:x.online,history:x.history});$("targetInput").value=state.target?.value||"";if(state.target){const k=document.querySelector('input[name="kind"][value="'+state.target.kind+'"]');if(k)k.checked=true;}renderTargetNote();renderPurposes();renderTools();renderSystem();renderHistory();renderManager();renderResult();}
setInterval(async()=>{if($("workspace").classList.contains("hidden"))return;try{let x=await api("system");state.system=x.system;state.online=x.online;renderSystem()}catch(e){}},20000);
function renderManager(){$("managerList").innerHTML=state.tools.map(t=>'<div class="manager-row"><span class="tool-icon '+esc(t.color)+'">'+esc(t.icon)+'</span><div class="content"><b>'+esc(t.name)+'</b><small>'+esc(t.description)+'</small><a href="'+esc(t.docs)+'" target="_blank" rel="noreferrer">Documentation ↗</a></div>'+statusLabel(t)+'<button data-profile="'+esc(t.id)+'">Open</button>'+(t.status==="Missing"?'<button class="install" data-install="'+esc(t.id)+'">Install</button>':"")+'</div>').join("");$("managerList").querySelectorAll("[data-profile]").forEach(b=>b.onclick=()=>openProfile(b.dataset.profile));$("managerList").querySelectorAll("[data-install]").forEach(b=>b.onclick=()=>install(b.dataset.install));}
async function refreshTools(){try{state.tools=await api("tools");renderTools();renderManager();toast("Package status refreshed.")}catch(e){fail(e)}}$("refreshTools").onclick=refreshTools;
async function install(id){try{let x=await api("install",{tool:id});if(confirm(x.message+"\n\n"+x.preview+"\n\nContinue?")){let result=await api("install",{tool:id,confirm:true});toast(result.message);}}catch(e){fail(e)}}
function page(p){for(let name of ["scan","manager","history","settings","about"])$(name+"Page").classList.toggle("hidden",name!==p);document.querySelectorAll(".nav").forEach(b=>b.classList.toggle("active",b.dataset.page===p));if(p==="history")updateHistory();}
document.querySelectorAll(".nav").forEach(b=>b.onclick=()=>page(b.dataset.page));
$("saveKey").onclick=async()=>{try{await api("key",{key:$("shodanKey").value});$("shodanKey").value="";toast("Shodan key updated for this session.")}catch(e){fail(e)}};
$("dashboardAudio").onchange=e=>state.muted=!e.target.checked;
$("logout").onclick=async()=>{try{await api("logout",{});hide("workspace");show("login");$("accepted").checked=false;state.target=null;state.selected=null;state.result=null;checkLoginNetwork();}catch(e){fail(e)}};
$("startScan").onclick=()=>{if(!state.selected){toast("Select a tool first.",true);return;}openProfile(state.selected)};
let selectedMode=null,selectedNse=new Set(),lastNse=null,nseIndex=null,nseSequence=0,showUnavailable=true;
function nseProfileMissing(m,t){return !!(nseIndex&&t?.id==="nmap"&&m?.id.startsWith("nse:")&&m.id!=="nse:batch"&&!nseIndex.scripts.some(s=>s.name===m.id.slice(4)&&s.runnable))}
function runnable(m,t){if(!m||nseProfileMissing(m,t))return false;if(m.live_mode)return runnable({...m,id:m.live_mode,live_mode:null},{id:"native"});if(!state.target)return true;if(m.id==="import")return true;if(t.id==="shodan")return state.target.public;if(state.target.lab)return true;const websiteMode=(["native","nmap"].includes(t.id)&&["web-connect","headers","security-headers","redirect","certificate","dns"].includes(m.id))||(t.id==="nikto"&&["headers","security-headers","redirect"].includes(m.id))||(["sslscan","testssl"].includes(t.id)&&m.id==="certificate");return !!(state.target.public_web&&m.public&&websiteMode)}
function openProfile(id){
 const base=state.tools.find(x=>x.id===id);if(!base)return;
 // In every tool panel, offer the same visibly labelled ordinary website
 // diagnostics without pretending an incompatible external tool is executing.
 const shared=state.target?.public_web&&id!=="native"&&id!=="nmap"?(state.tools.find(x=>x.id==="native")?.modes||[]).filter(m=>m.public&&runnable(m,{id:"native"})&&!base.modes.some(x=>x.id===m.id&&runnable(x,base))).map(m=>({...m,id:"website:"+m.id,live_mode:m.id,title:m.title+" (built-in)"})):[];
 const t={...base,modes:[...base.modes,...shared]};
 state.selected=id;state.profile=t;renderTools();
 $("profileTitle").textContent=t.icon+"  "+t.name+" · Scan Options";
 showUnavailable=!state.target?.public_web||["IP","URL"].includes(state.target?.kind);selectedMode=(state.target?.public_web?t.modes.find(m=>m.public&&runnable(m,t))?.id:null)||t.modes.find(m=>runnable(m,t))?.id||null;selectedNse=new Set();lastNse=null;nseIndex=null;nseSequence++;
 $("runProfile").disabled=!selectedMode;$("runProfile").textContent="▶ Run selected option";
 const scope=state.target?.verified_lab?"Verified lab / dedicated server":state.target?.lab?"Local lab":state.target?.public_web?"Public website diagnostics":"Passive lookup / report review";
 $("profileBody").innerHTML='<p class="profile-desc">'+esc(t.description)+'</p><p class="profile-desc">Target: <b>'+esc(targetLabel(state.target))+'</b> · '+scope+'</p>'+
 (state.target?.public_web?'<div class="public-profile"><b id="compatibleCount"></b><label><input type="checkbox" id="showUnavailable" '+(showUnavailable?'checked':'')+'> Show lab-only / unavailable options</label>'+(t.id==="nmap"?'<p>Public checks below use the built-in engine, not external Nmap or NSE.</p>':t.id!=="native"?'<p>Shared live website options run through PentVectis Diagnostics, not the selected external tool.</p><button type="button" class="secondary" id="openLiveChecks">↗ Open dedicated live website workspace</button>':'')+(state.target?.public&&state.target.addresses?.length===1&&/^\d+\.\d+\.\d+\.\d+$/.test(state.target.ip)?'<button type="button" class="secondary" id="profilePeer">Verify an on-link lab host I control</button>':'')+'</div>':'')+
 '<input class="profile-search" id="modeSearch" aria-label="Filter scan options" placeholder="Search scan options…"><div class="modes" id="modeList"></div>'+
 (t.id==="nmap"?'<details '+(state.target?.public_web?'':'open ')+'class="nse-directory" id="nseDirectory"><summary>📚 NSE Scripting Engine · Script inventory</summary><div class="nse-toolbar"><input class="profile-search" id="nseSearch" aria-label="Search NSE scripts" placeholder="Search scripts…"><select id="nseCategory" aria-label="Filter by NSE category"><option value="">All categories</option></select><button type="button" id="refreshNse" class="secondary">↻ Refresh</button></div><div class="nse-actions"><select id="nseStatus" class="nse-status" aria-label="Filter inventory by availability"><option value="">All availability</option><option value="installed">Installed only</option><option value="diagnostic">Installed lab diagnostics</option><option value="review">Installed review only</option><option value="missing">Missing files</option></select><button type="button" id="nseShowAll" class="secondary">Show all</button><button type="button" id="nseDiagnostics" class="secondary">Diagnostic profiles</button><button type="button" id="nseClear" class="secondary">Clear selection</button><button type="button" id="nseExport" class="secondary">Export inventory</button></div><p class="profile-desc">Check multiple scripts. Run up to four supported lab diagnostics together. Other scripts can be selected for review; missing files are clearly marked.</p><small id="nseCount" aria-live="polite">Reading local Nmap inventory…</small><div id="nseSelection" class="nse-selection"></div><div class="nse-list" id="nseList"></div><div id="nseDetails" class="nse-details hidden"></div><p><a href="https://nmap.org/nsedoc/" target="_blank" rel="noreferrer">Official NSE documentation ↗</a></p></details>':"")+
 '<div id="modeOptions"></div><label class="check profile-auth"><input id="authorization" type="checkbox"> I have explicit authorization to assess the selected target.</label>';
 if(state.target?.public_web){
   $("showUnavailable").onchange=e=>{showUnavailable=e.target.checked;renderModeList()};
   if(t.id!=="native"&&t.id!=="nmap")$("openLiveChecks").onclick=()=>openProfile("native");
   if($("profilePeer"))$("profilePeer").onclick=()=>{nseSequence++;$("profileDialog").close();$("peerBegin").click()};
 }
 profileError(selectedMode?"":"No compatible executable profile for this target. Use standard website checks or verify a directly attached lab peer you control.");renderModeList();$("modeSearch").oninput=renderModeList;renderModeOptions();
 if(!$("profileDialog").open)$("profileDialog").showModal();
 if(t.id==="nmap"){
   $("refreshNse").onclick=()=>loadNseDirectory();
   $("nseShowAll").onclick=()=>{resetNseFilters();renderNseRows()};
   $("nseDiagnostics").onclick=()=>{resetNseFilters();$("nseStatus").value="diagnostic";renderNseRows()};
   $("nseClear").onclick=()=>{selectedNse.clear();lastNse=null;updateNseSelection()};
   $("nseExport").onclick=()=>{const report=nseInventoryReport(nseIndex);if(!report){profileError("Refresh the NSE inventory before exporting.");return;}const blob=new Blob([JSON.stringify(report,null,2)],{type:"application/json"});const url=URL.createObjectURL(blob),a=document.createElement("a");a.href=url;a.download="pentvectis-nse-inventory.json";a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);};

   loadNseDirectory();
 }
}
function renderModeList(){
 const t=state.profile,q=$("modeSearch").value.trim().toLowerCase();
 if(state.target?.public_web){
   const count=t.modes.filter(m=>runnable(m,t)).length;
   $("compatibleCount").textContent=count+" of "+t.modes.length+" profiles available for this target";
   $("modeSearch").placeholder="Search "+(showUnavailable?t.modes.length:count)+" scan options…";
 }
 const ordered=t.modes.map((m,i)=>({m,i}));if(state.target?.public_web)ordered.sort((a,b)=>Number(runnable(b.m,t))-Number(runnable(a.m,t)));
 $("modeList").innerHTML=ordered.map(({m,i})=>{
   if(q&&!((m.id+" "+m.title+" "+m.description).toLowerCase().includes(q)))return "";
   const ok=runnable(m,t);if(state.target?.public_web&&!showUnavailable&&!ok)return "";const missing=nseProfileMissing(m,t);const scope=m.id.startsWith("nse:")?"NSE diagnostic · lab":m.public?(m.live_mode||(t.id==="nmap"&&state.target?.public_web)?"Live website · built-in":"Live website / lab"):m.id==="import"?"Report review":t.id==="shodan"?"Passive lookup":"Local lab";
   return '<label class="mode"><input type="radio" name="mode" value="'+esc(m.id)+'" '+(m.id===selectedMode?"checked":"")+(ok?"":" disabled")+'><div><strong><span class="number">'+String(i+1).padStart(2,"0")+'</span>'+esc(m.title)+'</strong><small>'+esc(m.description)+'</small><span class="scope">'+scope+(ok?"":missing?" · Not available in system Nmap":" · Unavailable for current target")+'</span></div></label>';
 }).join("")||'<small>No matching options.</small>';
 $("modeList").querySelectorAll('[name="mode"]').forEach(r=>r.onchange=()=>{
   selectedMode=r.value;profileError("");$("runProfile").disabled=false;$("runProfile").textContent="▶ Run selected option";
   if(selectedMode==="nse:batch"){updateNseSelection();return;}
   selectedNse.clear();lastNse=null;
   if(nseIndex&&state.profile.id==="nmap"){renderNseRows();hide("nseDetails")}
   renderModeOptions();
 });
}
function resetNseFilters(){
 $("nseSearch").value="";$("nseCategory").value="";$("nseStatus").value="";
}
function nseCanRun(script){return !!(script?.runnable&&state.profile?.modes.some(m=>m.id==="nse:"+script.name))}
function selectedDiagnosticNames(){return [...selectedNse].filter(name=>nseCanRun(nseIndex?.scripts.find(s=>s.name===name)))}
function selectNse(name,checked=true){
 const item=nseIndex?.scripts.find(x=>x.name===name);if(!item)return;
 if(checked){selectedNse.add(name);lastNse=name;}else{selectedNse.delete(name);if(lastNse===name)lastNse=[...selectedNse].at(-1)||null}
 updateNseSelection();
}
function updateNseSelection(){
 const names=selectedDiagnosticNames();
 selectedMode=names.length?"nse:batch":null;profileError("");
 renderModeList();renderNseRows();renderModeOptions();
 const scopeOk=!!(state.target?.lab);
 $("runProfile").disabled=!names.length||names.length>4||!scopeOk;
 $("runProfile").textContent=names.length?"▶ Run "+names.length+" diagnostic"+(names.length===1?"":"s"):"▶ Select diagnostics";
 const d=$("nseDetails"),item=nseIndex?.scripts.find(x=>x.name===lastNse);
 if(!item){hide("nseDetails");return;}
 d.classList.remove("hidden");
 d.innerHTML='<b>'+esc(item.name)+'.nse</b><p>'+esc(item.description)+'</p><small>Categories: '+esc(item.categories.join(", ")||"Unclassified")+'</small><small>Location: '+esc(item.sources.join(" · "))+'</small><p class="'+(nseCanRun(item)?"green":"amber")+'">'+(nseCanRun(item)?(state.target?.lab?"Diagnostic selected. Run together with other supported diagnostic selections.":"Installed diagnostic; execution requires a local lab target."):esc(item.reason||"This script is for review only; it will not execute."))+'</p>';
}
function nseStatusMatches(s,filter){if(filter==="installed")return s.installed!==false;if(filter==="diagnostic")return nseCanRun(s);if(filter==="review")return s.installed!==false&&!nseCanRun(s);if(filter==="missing")return s.installed===false;return true}
function nseRowStatus(s){if(s.runnable&&!state.target?.lab)return state.target?"Diagnostic · lab only":"Diagnostic · select lab target";return s.status||(s.runnable?"Diagnostic":"Installed · review")}
function nseInventoryReport(index){
 if(!index)return null;
 return {product:"PentVectis",version:"1.1.0",updated:index.updated,reference_count:index.reference_count,total_count:index.scripts.length,installed_count:index.installed_count,supported_diagnostics:index.supported,installed_diagnostics:index.curated,reference_missing_count:index.reference_missing_count,scripts:index.scripts.map(s=>({name:s.name,categories:s.categories,installed:s.installed===true,diagnostic:s.runnable===true,reference:s.listed===true,status:s.status}))};
}
function renderNseRows(){
 if(!nseIndex||!$("nseDirectory"))return;
 const q=$("nseSearch").value.trim().toLowerCase(),cat=$("nseCategory").value,availability=$("nseStatus").value;
 const rows=nseIndex.scripts.filter(s=>nseStatusMatches(s,availability)&&(!cat||(cat==="Unclassified"?!s.categories.length:s.categories.includes(cat)))&&(s.name+" "+s.categories.join(" ")+" "+(s.status||"")).toLowerCase().includes(q));
 const total=nseIndex.scripts.length,names=selectedDiagnosticNames(),review=selectedNse.size-names.length;const installed=nseIndex.installed_count??(nseIndex.installed?total:0);
 $("nseCount").textContent="Installed: "+installed+" · Showing: "+rows.length+(rows.length!==total?" (filtered)":" (all)")+" · Inventory: "+total+" · Supplied list: "+(nseIndex.reference_count||0)+" · Missing: "+(nseIndex.reference_missing_count||0)+" · Installed diagnostics: "+nseIndex.curated+" / "+(nseIndex.supported??nseIndex.curated)+" · Installed review: "+(nseIndex.installed_review_count??Math.max(0,installed-nseIndex.curated))+" · Updated: "+nseIndex.updated;
 $("nseCount").title=(nseIndex.sources||[]).join(" · ");
 $("nseSelection").innerHTML='<b>'+selectedNse.size+' selected</b> · '+names.length+' diagnostic · '+review+' review only'+(names.length>4?' <span class="amber">Select at most 4 diagnostics to run.</span>':"")+(names.length&&!state.target?.lab?' <span class="amber">Select a local lab target to run.</span>':"")+(review?' <span class="nse-ref">Review-only selections will not execute.</span>':"");
 const scrollPosition=$("nseList").scrollTop||0;
 $("nseList").innerHTML=rows.map(s=>'<label class="nse-item '+(selectedNse.has(s.name)?"selected":"")+'"><input type="checkbox" name="nseScript" value="'+esc(s.name)+'" '+(selectedNse.has(s.name)?"checked":"")+'><span>'+esc(s.name)+'</span><span title="'+esc(s.reason||"")+'" class="'+(s.runnable?"nse-ready":"nse-ref")+'">'+(esc(nseRowStatus(s)))+'</span><small>'+esc(s.categories.join(", ")||"Unclassified")+'</small></label>').join("")||'<p class="profile-desc">No matching scripts.</p>';
 $("nseList").querySelectorAll('[name="nseScript"]').forEach(r=>r.onchange=()=>selectNse(r.value,r.checked));
 $("nseList").scrollTop=scrollPosition;
}
async function loadNseDirectory(){
 const seq=++nseSequence;
 try{
   $("refreshNse").disabled=true;$("nseCount").textContent="Refreshing local inventory…";const x=await api("nse?refresh=1");
   if(seq!==nseSequence||state.profile?.id!=="nmap"||!$("nseDirectory"))return;
   nseIndex=x;
   const cats=[...new Set(x.scripts.flatMap(s=>s.categories.length?s.categories:["Unclassified"]))].sort();
   $("nseCategory").innerHTML='<option value="">All categories</option>'+cats.map(c=>'<option value="'+esc(c)+'">'+esc(c)+'</option>').join("");
   resetNseFilters();
   $("nseSearch").oninput=renderNseRows;$("nseCategory").onchange=renderNseRows;$("nseStatus").onchange=renderNseRows;
   const present=new Set(x.scripts.map(s=>s.name));
   const before=selectedNse.size;selectedNse=new Set([...selectedNse].filter(n=>present.has(n)));
   if(lastNse&&!present.has(lastNse))lastNse=[...selectedNse].at(-1)||null;
   if(before||selectedMode==="nse:batch"){updateNseSelection();if(before>selectedNse.size)profileError("Removed selections for scripts no longer in the inventory.");}
   else{renderNseRows();renderModeList();const m=state.profile.modes.find(m=>m.id===selectedMode),notice="This diagnostic is no longer available in the system Nmap directory. Choose an installed profile.";if(m&&nseProfileMissing(m,state.profile)){$("runProfile").disabled=true;profileError(notice);}else if(m){$("runProfile").disabled=!runnable(m,state.profile);if($("profileError").textContent===notice)profileError("");}}
 }catch(e){if(seq===nseSequence&&$("nseCount"))$("nseCount").textContent=e.message}
 finally{if(seq===nseSequence&&$("refreshNse"))$("refreshNse").disabled=false;}
}
function renderModeOptions(){const m=state.profile.modes.find(x=>x.id===selectedMode);let html="";if(!m){$("modeOptions").innerHTML='<p class="profile-desc">Select an available diagnostic profile to configure scan options.</p>';return;}
if(m.ports){const defaults=m.id==="nse:batch"?[...new Set(selectedDiagnosticNames().flatMap(name=>state.profile.modes.find(x=>x.id==="nse:"+name)?.default_ports||[]))]:m.default_ports||[22,80,443];html+='<div class="profile-field"><b>Numbered TCP service presets ('+state.ports.length+')</b><p class="profile-desc">Select 1–12 ports. Labels are conventional services, not confirmed detections.</p><div class="port-grid">'+state.ports.map(([p,n],i)=>'<label><input type="checkbox" name="servicePort" value="'+p+'" '+(defaults.includes(p)?"checked":"")+'><span><span class="number">'+String(i+1).padStart(2,"0")+'</span>'+p+' '+esc(n)+'</span></label>').join("")+'</div></div>'}
if(m.port){const web=state.target?.public_web;const mode=m.live_mode||m.id;const def=mode==="certificate"?443:state.target?.port||(state.target?.scheme==="http"||(!web&&["headers","redirect","security-headers"].includes(mode))?80:443);html+='<div class="profile-field"><label>Port '+(web?'<select id="singlePort">'+(mode==="certificate"?'<option>443</option>':[80,443].map(p=>'<option '+(p===def?'selected':'')+'>'+p+'</option>').join(""))+'</select>':'<input id="singlePort" type="number" min="1" max="65535" value="'+def+'">')+'</label></div>';}
if(m.count)html+='<div class="profile-field"><label>Echo probes <select id="probeCount"><option>1</option><option>2</option><option selected>3</option></select></label></div>';
if(m.interface)html+='<div class="profile-field"><label>Interface <select id="iface"><option value="">Select interface</option>'+(state.system?.interfaces||[]).filter(x=>x!=="lo").map(x=>'<option>'+esc(x)+'</option>').join("")+'</select></label></div>';
if(m.file)html+='<div class="profile-field"><label>Report file (max 200 KB) <input type="file" id="reportFile" accept=".xml,.txt,.json,.log"></label></div>';
$("modeOptions").innerHTML=html;}
$("closeProfile").onclick=()=>{nseSequence++;$("profileDialog").close()};
$("runProfile").onclick=async()=>{profileError("");if(state.job){profileError("A scan is already running. Stop it or wait for completion.");return;} $("runProfile").disabled=true;try{if(!state.target)throw new Error("Set a target on the Network Scan page.");if(!$("authorization").checked)throw new Error("Confirm authorization.");const m=state.profile.modes.find(x=>x.id===selectedMode),o={};if(!m)throw new Error("Select an executable diagnostic profile.");if(nseProfileMissing(m,state.profile))throw new Error("This diagnostic is not available in the system Nmap directory.");if(!runnable(m,state.profile))throw new Error("Select a profile supported for this target. Local lab profiles require an authorized lab IP.");if(m.id==="nse:batch"){o.scripts=selectedDiagnosticNames();if(o.scripts.length<1||o.scripts.length>4)throw new Error("Select 1–4 supported NSE diagnostic scripts.");}if(m.ports){o.ports=[...document.querySelectorAll('[name="servicePort"]:checked')].map(x=>Number(x.value));if(o.ports.length<1||o.ports.length>12)throw new Error("Select 1–12 supported TCP service presets.");}if(m.port){o.port=Number($("singlePort").value);if(!Number.isInteger(o.port)||o.port<1||o.port>65535)throw new Error("Port must be between 1 and 65535.");}if(m.count)o.count=Number($("probeCount").value);if(m.interface)o.interface=$("iface").value;if(m.file){const f=$("reportFile").files[0];if(!f||f.size>200000)throw new Error("Select a report up to 200 KB.");o.report=await f.text();}
const r=await api("run",{tool:m.live_mode?"native":state.profile.id,mode:m.live_mode||m.id,options:o,authorized:true});state.job=r.id;state.result={state:"Queued",rows:[],output:"",tool:m.live_mode?"PentVectis Diagnostics":state.profile.name,target:targetLabel(state.target),resolved_ip:state.target.ip};$("profileDialog").close();page("scan");setTab("results");poll(r.id);}catch(e){fail(e)}finally{$("runProfile").disabled=selectedMode==="nse:batch"?(!state.target?.lab||selectedDiagnosticNames().length<1||selectedDiagnosticNames().length>4):!!state.target&&!runnable(state.profile?.modes.find(m=>m.id===selectedMode),state.profile)}};
async function poll(id){if(state.job!==id)return;try{state.result=await api("job/"+id);renderResult();if(["Running","Queued"].includes(state.result.state))setTimeout(()=>poll(id),700);else{state.job=null;updateHistory();if(state.result.state==="Failed"){setTab("results");toast("Scan failed. See the persistent error in Scan Results.",true);}else toast(state.result.state+" · "+state.result.tool);}}catch(e){state.job=null;fail(e)}}
$("cancelScan").onclick=async()=>{if(state.job)try{await api("cancel",{id:state.job});toast("Cancellation requested.")}catch(e){fail(e)}};
function setTab(t){state.tab=t;document.querySelectorAll("[data-tab]").forEach(b=>b.classList.toggle("selected",b.dataset.tab===t));renderResult();}
document.querySelectorAll("[data-tab]").forEach(b=>b.onclick=()=>setTab(b.dataset.tab));
function historyMarkup(){return state.history.length?state.history.map(h=>'<div class="history-row"><div class="content"><b>'+esc(h.tool)+' · '+esc(h.target)+'</b>'+ (resolvedLabel(h)?'<small>'+esc(resolvedLabel(h).slice(3))+'</small>':'') +'<small>'+esc(h.time)+' · '+esc(h.mode)+' · '+esc(h.state)+'</small></div><button data-history="'+esc(h.id)+'">View</button></div>').join(""):'<div class="empty">No scan history yet.</div>';}
function bindHistory(root){root.querySelectorAll("[data-history]").forEach(b=>b.onclick=async()=>{try{state.result=await api("history/"+b.dataset.history);page("scan");setTab("results")}catch(e){fail(e)}})}
function renderHistory(){$("historyList").innerHTML=historyMarkup();bindHistory($("historyList"));}
async function updateHistory(){try{state.history=await api("history");renderHistory();if(state.tab==="history")renderResult()}catch(e){fail(e)}}
function renderResult(){const r=state.result;$("jobState").textContent=r? r.state+" · "+r.tool:"";$("cancelScan").classList.toggle("hidden",!r||!["Queued","Running"].includes(r.state));$("exportScan").classList.toggle("hidden",!r||["Queued","Running"].includes(r.state));
if(state.tab==="history"){$("results").innerHTML=historyMarkup();bindHistory($("results"));return;}
if(!r){$("results").innerHTML='<div class="empty"><span>▣</span><strong>Ready to scan</strong><small>Set a target, choose a purpose and open a tool profile.</small></div>';return;}
if(["Queued","Running"].includes(r.state)){$("results").innerHTML='<div class="empty"><span>⌁</span><strong>'+esc(r.state)+' · '+esc(r.tool)+'</strong><small>Target '+esc(r.target)+esc(resolvedLabel(r))+' · Waiting for tool output…</small></div>';return;}
if(state.tab==="results"&&r.rows?.length){$("results").innerHTML='<p class="result-note">'+esc(r.tool)+' · '+esc(r.target)+esc(resolvedLabel(r))+' · '+esc(r.state)+(r.scripts?.length?" · "+esc(r.scripts.join(", ")):"")+'</p><table><thead><tr><th>Port</th><th>Protocol</th><th>State</th><th>Service</th></tr></thead><tbody>'+r.rows.map(q=>'<tr><td>'+esc(q.port)+'</td><td>'+esc(q.protocol)+'</td><td>'+esc(q.state)+'</td><td>'+esc(q.service)+'</td></tr>').join("")+'</tbody></table>'+r.rows.flatMap(q=>(q.scripts||[]).map(x=>'<div class="nse-details"><b>'+esc(x.id)+' · '+esc(q.port)+'/'+esc(q.protocol)+'</b><pre>'+esc(x.output)+'</pre></div>')).join("");}
else{$("results").innerHTML='<p class="result-note">'+esc(r.tool)+' · '+esc(r.target)+esc(resolvedLabel(r))+' · '+esc(r.state)+'</p><pre>'+esc(r.output||"No output returned.")+'</pre>';}
}
$("exportScan").onclick=()=>{if(!state.result)return;let blob=new Blob([JSON.stringify(state.result,null,2)],{type:"application/json"});let a=document.createElement("a");a.href=URL.createObjectURL(blob);a.download="pentvectis-"+(state.result.id||"result")+".json";a.click();setTimeout(()=>URL.revokeObjectURL(a.href),1000)};
