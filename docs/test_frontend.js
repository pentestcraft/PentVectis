// DOM-stub regression: verifies dialog error routing independent of a browser.
const vm=require("node:vm"),fs=require("node:fs"),assert=require("node:assert/strict"),{execFileSync}=require("node:child_process");
const nodes=new Map();
function node(id){
 if(!nodes.has(id)){
  const classes=new Set(["hidden"]);
  nodes.set(id,{id,textContent:"",innerHTML:"",value:"",disabled:false,open:false,style:{},checked:false,
   classList:{add:x=>classes.add(x),remove:x=>classes.delete(x),contains:x=>classes.has(x),toggle:(x,on)=>{if(on)classes.add(x);else classes.delete(x);}},
   focus(){},play:()=>Promise.resolve(),pause(){},querySelectorAll:()=>[]});
 }
 return nodes.get(id);
}
const ctx=vm.createContext({document:{getElementById:node,querySelector:()=>({content:"test"}),querySelectorAll:()=>[]},performance:{now:()=>0},setInterval:()=>1,clearInterval(){},setTimeout:()=>1,clearTimeout(){},console});
vm.runInContext(fs.readFileSync("static/app.js","utf8"),ctx);
(async()=>{
 node("profileDialog").open=true;
 vm.runInContext('fail(new Error("Required tool is missing"))',ctx);
 assert.equal(node("profileError").textContent,"Required tool is missing");
 assert.equal(node("profileError").classList.contains("hidden"),false);
 assert.equal(node("toast").textContent,"");
 await node("runProfile").onclick();
 assert.match(node("profileError").textContent,/Set a target/);
 assert.equal(node("runProfile").disabled,false);
 vm.runInContext('state.target={lab:false,public:true,public_web:true};',ctx);
 assert.equal(vm.runInContext('runnable({id:"headers",public:true},{id:"native"})',ctx),true);
 assert.equal(vm.runInContext('runnable({id:"nse:ssl-cert"},{id:"nmap"})',ctx),false);
 assert.equal(vm.runInContext('targetKind("https://example.com")',ctx),"URL");
 assert.equal(vm.runInContext('targetKind("192.168.56.101")',ctx),"IP");
 assert.equal(vm.runInContext('targetKind("::1")',ctx),"IP");
 assert.equal(vm.runInContext('targetKind("example.com")',ctx),"Hostname");
 let submittedTarget;
 ctx.fetch=async(url,opts)=>{submittedTarget=JSON.parse(opts.body);return {ok:true,json:async()=>({...submittedTarget,lab:true,ip:"192.168.56.101"})}};
 node("targetInput").value="192.168.56.101";
 await node("setTarget").onclick();
 assert.equal(submittedTarget.kind,"IP");
 assert.equal(vm.runInContext("state.purpose",ctx),"all");
 assert.equal(vm.runInContext('runnable({id:"connect"},{id:"native"})',ctx),true);
 vm.runInContext('state.target={lab:false,public:true,public_web:true};',ctx);

 assert.equal(vm.runInContext('runnable({id:"web-connect",public:true},{id:"nmap"})',ctx),true);
 assert.equal(vm.runInContext('runnable({id:"headers",public:true},{id:"nikto"})',ctx),true);
 vm.runInContext('state.tools=[{id:"rustscan",name:"RustScan",icon:"R",status:"Installed",color:"red",description:"Lab diagnostic",purposes:["port"],modes:[{id:"connect",title:"TCP",description:"Lab"}]}];openProfile("rustscan")',ctx);
 assert.equal(vm.runInContext("selectedMode",ctx),null);
 assert.equal(node("runProfile").disabled,true);
 assert.match(node("profileError").textContent,/No compatible executable profile/);
 // Reproduce the actual reported Nmap panel with the real Python catalog.
 ctx.liveCatalog=JSON.parse(execFileSync("python3",["-c","import json; from catalog import TOOLS; print(json.dumps(TOOLS))"],{encoding:"utf8"})).map(t=>({...t,status:"Installed"}));
 ctx.fetch=async()=>({ok:true,json:async()=>({scripts:[],curated:0,supported:37})});
 vm.runInContext('state.tools=liveCatalog;state.target={value:"facebook.com",host:"facebook.com",ip:"93.184.216.34",lab:false,public:true,public_web:true};openProfile("nmap")',ctx);
 assert.match(node("compatibleCount").textContent,/6 of 46 profiles available/);
 assert.equal(vm.runInContext("selectedMode",ctx),"web-connect");
 assert.equal(node("runProfile").disabled,false);
 assert.equal((node("modeList").innerHTML.match(/type="radio"/g)||[]).length,6);
 assert.doesNotMatch(node("modeList").innerHTML,/ disabled/);
 assert.match(node("modeList").innerHTML,/TLS certificate/);
 node("showUnavailable").onchange({target:{checked:true}});
 assert.equal((node("modeList").innerHTML.match(/type="radio"/g)||[]).length,46);
 assert.match(node("modeList").innerHTML,/Unavailable for current target/);
 node("showUnavailable").onchange({target:{checked:false}});
 // The reported globally numbered target: IP and URL show all profiles,
 // with compatible profiles first; no empty selectable list.
 for(const kind of ["IP","URL"]){
   vm.runInContext('state.target={value:"150.1.7.100",ip:"150.1.7.100",addresses:["150.1.7.100"],kind:'+JSON.stringify(kind)+',lab:false,public:true,public_web:true};openProfile("nmap");renderTargetNote()',ctx);
   assert.equal(vm.runInContext("showUnavailable",ctx),true);
   assert.equal((node("modeList").innerHTML.match(/type="radio"/g)||[]).length,46);
   assert.match(node("modeList").innerHTML,/value="web-connect" checked/);
   assert.equal(node("runProfile").disabled,false);
   assert.match(node("compatibleCount").textContent,/6 of 46/);
 }
 vm.runInContext('state.target={value:"150.1.7.100",ip:"150.1.7.100",kind:"IP",lab:true,verified_lab:true,public:false,public_web:false};openProfile("nmap");renderTargetNote()',ctx);
 assert.match(node("targetNote").textContent,/Verified lab/);
 assert.equal(vm.runInContext("selectedMode",ctx),"connect");
 assert.equal(node("runProfile").disabled,false);
 vm.runInContext('state.target={value:"facebook.com",host:"facebook.com",ip:"93.184.216.34",lab:false,public:true,public_web:true,kind:"Hostname"};',ctx);
 // All tool panels expose built-in website checks without claiming external execution.
 for(const t of ctx.liveCatalog){
   vm.runInContext('openProfile('+JSON.stringify(t.id)+')',ctx);
   assert.equal(node("runProfile").disabled,false,t.id);
   assert.match(node("compatibleCount").textContent,/^[6-9] of /,t.id);
 }
 let requestedLive;
 ctx.fetch=async(url,opts)=>{
   if(url==="/api/run"){requestedLive=JSON.parse(opts.body);return {ok:true,json:async()=>({id:"public-check-fixture"})}}
   return {ok:true,json:async()=>({state:"Running",rows:[],output:"",scripts:[]})}
 };
 vm.runInContext('openProfile("rustscan");state.job=null;',ctx);
 node("authorization").checked=true;
 node("profileDialog").close=()=>{node("profileDialog").open=false};
 await node("runProfile").onclick();
 assert.equal(requestedLive.tool,"native");
 assert.equal(requestedLive.mode,"web-connect");
 vm.runInContext('state.job=null;state.target={lab:true};',ctx);
 node("profileDialog").open=true;

 vm.runInContext('profileError("")',ctx);
 assert.equal(node("profileError").classList.contains("hidden"),true);
 vm.runInContext('state.profile={id:"nmap",modes:[{id:"nse:batch",title:"Multiple NSE diagnostics",description:"Batch",ports:true},{id:"nse:ssl-cert",title:"ssl-cert",description:"Certificate",ports:true,default_ports:[443]},{id:"nse:ssh-hostkey",title:"ssh-hostkey",description:"SSH",ports:true,default_ports:[22]}]}; state.target={lab:true}; state.ports=[[22,"SSH"],[80,"HTTP"],[443,"HTTPS"]]; nseIndex={installed:true,curated:2,updated:"now",scripts:[{name:"ssl-cert",categories:["safe"],sources:["/system"],runnable:true,description:"Certificate"},{name:"ssh-hostkey",categories:["safe"],sources:["/system"],runnable:true,description:"SSH key"},{name:"catalog-only",categories:["intrusive"],sources:["/system"],runnable:false,description:"Reference"}]};',ctx);
 vm.runInContext('selectNse("catalog-only")',ctx);
 assert.equal(vm.runInContext('selectedNse.has("catalog-only")',ctx),true);
 assert.equal(vm.runInContext('selectedMode',ctx),null);
 assert.equal(node("runProfile").disabled,true);
 assert.match(node("nseDetails").innerHTML,/review only/);
 vm.runInContext('selectNse("ssl-cert");selectNse("ssh-hostkey")',ctx);
 assert.equal(vm.runInContext('selectedMode',ctx),"nse:batch");
 assert.equal(node("runProfile").disabled,false);
 assert.match(node("modeOptions").innerHTML,/value="443" checked/);
 assert.match(node("modeOptions").innerHTML,/value="22" checked/);
 assert.doesNotMatch(node("modeOptions").innerHTML,/value="80" checked/);
 assert.equal(vm.runInContext('JSON.stringify(selectedDiagnosticNames())',ctx),'["ssl-cert","ssh-hostkey"]');
 assert.match(node("nseSelection").innerHTML,/3 selected.*2 diagnostic.*1 review only/);
 vm.runInContext('selectNse("ssh-hostkey",false)',ctx);
 assert.equal(vm.runInContext('JSON.stringify(selectedDiagnosticNames())',ctx),'["ssl-cert"]');
 // Preserve the submitted label independently of the IP in results and system panel.
 vm.runInContext('state.target={value:"https://pentestcraft.org/",host:"pentestcraft.org",ip:"93.184.216.34",public_web:true};state.system={hostname:"test",username:"test",cpu:2,ram:[1,2],disk:[1,2],kernel:"test",ips:["127.0.0.1"]};renderSystem();renderTargetNote();',ctx);
 assert.match(node("systemRows").innerHTML,/Selected Target<\/span><span class="sys-value">https:\/\/pentestcraft.org\//);
 assert.match(node("systemRows").innerHTML,/Resolved Target IP<\/span><span class="sys-value">93.184.216.34/);
 assert.match(node("targetNote").textContent,/https:\/\/pentestcraft.org\//);
 vm.runInContext('state.result={state:"Completed",tool:"Native",target:"pentestcraft.org",resolved_ip:"93.184.216.34",rows:[],output:"Result"};renderResult()',ctx);
 assert.match(node("results").innerHTML,/pentestcraft.org · Resolved IP: 93.184.216.34/);
 vm.runInContext('nseIndex.installed_count=1;nseIndex.reference_count=612;nseIndex.reference_missing_count=611;nseIndex.scripts=[{name:"mongodb-brute",categories:["brute"],sources:["/system"],runnable:false,status:"Credential audit · review",reason:"Metadata review only",description:"Script metadata"}];selectedNse.clear();renderNseRows();selectNse("mongodb-brute")',ctx);
 assert.match(node("nseList").innerHTML,/Credential audit · review/);
 assert.match(node("nseCount").textContent,/Installed: 1.*Supplied list: 612 · Missing: 611/);
 assert.equal(node("runProfile").disabled,true);
 vm.runInContext('delete nseIndex.installed_count;delete nseIndex.reference_count;delete nseIndex.reference_missing_count;',ctx);
 // Reproduce the user's 105 matching rows from a 612-script inventory.
 vm.runInContext('nseIndex.scripts=Array.from({length:612},(_,i)=>({name:"script-"+i,categories:[i<105?"discovery":"safe"],sources:["/usr/share/nmap/scripts"],runnable:false,description:"Fixture"}));selectedNse.clear();',ctx);
 node("nseCategory").value="discovery";
 vm.runInContext('renderNseRows()',ctx);
 assert.match(node("nseCount").textContent,/Installed: 612 · Showing: 105 \(filtered\)/);
 assert.equal(vm.runInContext("nseInventoryReport(nseIndex).scripts.length",ctx),612);
 assert.equal(vm.runInContext('"sources" in nseInventoryReport(nseIndex).scripts[0]',ctx),false);
 assert.equal(vm.runInContext('"command" in nseInventoryReport(nseIndex).scripts[0]',ctx),false);

 vm.runInContext('resetNseFilters();renderNseRows()',ctx);
 assert.match(node("nseCount").textContent,/Installed: 612 · Showing: 612 \(all\)/);
 assert.equal((node("nseList").innerHTML.match(/type="checkbox"/g)||[]).length,612);
 // Availability filters must not hide entries after Show all / Refresh.
 vm.runInContext('nseIndex.scripts=[{name:"ssl-cert",installed:true,runnable:true,categories:["safe"],sources:["/system"],description:"Certificate"},{name:"afp-brute",installed:true,runnable:false,categories:["brute"],sources:["/system"],description:"Metadata",status:"Credential audit · review"},{name:"ssh-hostkey",installed:false,runnable:false,categories:[],sources:["reference"],description:"Missing",status:"Not installed"}];nseIndex.installed_count=2;nseIndex.curated=1;nseIndex.supported=37;nseIndex.reference_count=3;nseIndex.reference_missing_count=1;nseIndex.installed_review_count=1;state.target={lab:true};',ctx);
 for(const [filter,name,count] of [["installed","ssl-cert",2],["diagnostic","ssl-cert",1],["review","afp-brute",1],["missing","ssh-hostkey",1]]){
   node("nseStatus").value=filter;vm.runInContext("renderNseRows()",ctx);
   assert.ok(node("nseList").innerHTML.includes(name));
   assert.equal((node("nseList").innerHTML.match(/type="checkbox"/g)||[]).length,count);
 }
 vm.runInContext('resetNseFilters();renderNseRows();renderModeList()',ctx);
 assert.equal((node("nseList").innerHTML.match(/type="checkbox"/g)||[]).length,3);
 assert.match(node("nseCount").textContent,/Installed diagnostics: 1 \/ 37/);
 assert.match(node("modeList").innerHTML,/Not available in system Nmap/);
 assert.equal(vm.runInContext('runnable({id:"nse:ssh-hostkey"},state.profile)',ctx),false);
 vm.runInContext('state.target={lab:false,public:true};renderNseRows()',ctx);
 assert.match(node("nseList").innerHTML,/Diagnostic · lab only/);
 // A real refresh response clears all filters and updates direct-mode availability.
 vm.runInContext('state.target={lab:true};selectedNse.clear();selectedMode="nse:ssh-hostkey";',ctx);
 node("nseStatus").value="missing";node("nseCategory").value="brute";node("nseSearch").value="afp";
 let payload=vm.runInContext("JSON.parse(JSON.stringify(nseIndex))",ctx);
 ctx.fetch=async()=>({ok:true,json:async()=>payload});
 await vm.runInContext('loadNseDirectory()',ctx);
 assert.equal(node("runProfile").disabled,true);
 assert.match(node("profileError").textContent,/no longer available/);
 assert.equal(node("nseStatus").value,"");
 assert.equal(node("nseCategory").value,"");
 assert.equal(node("nseSearch").value,"");
 assert.equal((node("nseList").innerHTML.match(/type="checkbox"/g)||[]).length,3);
 payload.scripts.find(s=>s.name==="ssh-hostkey").installed=true;
 payload.scripts.find(s=>s.name==="ssh-hostkey").runnable=true;
 payload.scripts.find(s=>s.name==="ssh-hostkey").status="Diagnostic";
 payload.curated=2;payload.installed_count=3;payload.reference_missing_count=0;payload.installed_review_count=1;
 await vm.runInContext('loadNseDirectory()',ctx);
 assert.equal(node("runProfile").disabled,false);
 assert.equal(node("profileError").textContent,"");
 console.log("PASS: persistent modal errors, scope filtering, NSE multi-select, diagnostic-only dispatch, recommended ports, 612-script filter reset, availability filters, inventory export completeness and refresh reactivation");
})().catch(e=>{console.error(e);process.exitCode=1});
