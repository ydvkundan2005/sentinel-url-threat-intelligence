import {severityLabel} from "./analyzer.js";
const $=id=>document.getElementById(id);
const esc=s=>String(s??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const row=(label,value)=>'<div class="data-row"><span class="data-label">'+esc(label)+'</span><strong class="data-value">'+esc(value??"Not available")+'</strong></div>';
const empty=(message)=>'<p class="empty-data">'+esc(message)+'</p>';
export function setStatus(s,error=false){const el=$("status");el.lastElementChild.textContent=s;el.classList.toggle("error",error)}
export function setBusy(v){$("scanBtn").disabled=v;$("scanBtn").querySelector("span").textContent=v?"Analysing…":"Analyse URL";$("scanBtn").querySelector("b").textContent=v?"…":"→"}
export function showResults(){$("results").hidden=false}
export function setEnrichmentState(s){$("enrichmentState").textContent=s}
export function showEnrichmentSkipped(){setEnrichmentState("LOCAL ONLY");$("rdapOutput").innerHTML=empty("Live domain registration lookup was not requested.");$("dnsOutput").innerHTML=empty("Live DNS lookups were not requested.");$("ipOutput").innerHTML=empty("Public IP enrichment was not requested.");$("reputationLinks").innerHTML=""}
export function renderAnalysis(a,id){
 $("caseId").textContent=id;$("riskScore").textContent=a.riskScore;
 $("severityBadge").textContent=severityLabel(a.severity);$("severityBadge").className="severity-badge "+a.severity;
 $("riskTitle").textContent=a.severity==="low"?"No common risk pattern detected":a.severity==="guarded"?"Some indicators need review": "Suspicious patterns require analyst review";
 $("riskSummary").textContent="A transparent heuristic score based on observable URL characteristics. This is not a confirmed threat verdict.";
 $("riskMeterFill").style.width=a.riskScore+"%";$("riskMeterFill").className=a.severity;
 $("submittedUrl").textContent=a.normalizedUrl;$("profileHost").textContent=a.hostname;$("profileDomain").textContent=a.rootDomain;$("profileLength").textContent=a.urlLength+" characters";$("profileParams").textContent=a.queryCount;$("protocolLabel").textContent=a.protocol;
 $("indicatorCount").textContent=a.indicators.length;
 $("indicatorList").innerHTML=a.indicators.map(x=>'<div class="indicator"><div class="indicator-title"><span>'+esc(x.title)+'</span><span class="indicator-points">+'+x.points+' pts</span></div><p class="indicator-evidence">'+esc(x.evidence)+'</p><p class="indicator-explanation">'+esc(x.explanation)+'</p></div>').join("");
 $("urlComponents").innerHTML=Object.entries(a.components).map(([k,v])=>'<div class="component"><small>'+esc(k.toUpperCase())+'</small><code>'+esc(v)+'</code></div>').join("");
 $("hostStructure").textContent=a.hostname.split(".").join("  /  ");$("analystNotes").value="";
}
export function renderRdap(r){
 if(r.status!=="complete"||!r.data){$("rdapOutput").innerHTML=empty(r.error||"Registration data is unavailable.");return}
 const d=r.data;
 $("rdapOutput").innerHTML='<div class="data-list">'+row("Domain",d.domain)+row("Registrar",d.registrar)+row("Registered",d.createdAt?new Date(d.createdAt).toLocaleDateString():"Not disclosed")+row("Domain age",Number.isInteger(d.ageDays)?d.ageDays+" days":"Not available")+row("Expires",d.expiresAt?new Date(d.expiresAt).toLocaleDateString():"Not disclosed")+row("Last updated",d.updatedAt?new Date(d.updatedAt).toLocaleDateString():"Not disclosed")+row("Status",(d.status||[]).join(", ")||"Not disclosed")+row("Name servers",(d.nameservers||[]).join(", ")||"Not disclosed")+'</div>';
}
export function renderDns(r){
 const records=r.records||[];
 if(!records.length){$("dnsOutput").innerHTML=empty(r.error||"No DNS records returned.");return}
 $("dnsOutput").innerHTML=records.map(x=>'<div class="record-group"><div class="record-head"><span class="record-type">'+esc(x.type)+' RECORD</span><span class="record-state">'+(x.error?"Unavailable":x.status===0?"NOERROR":x.status===3?"NXDOMAIN":esc(x.status??"Returned"))+'</span></div>'+(x.answers?.length?x.answers.map(a=>'<div class="record-answer">'+esc(a.data)+(a.ttl?' <span style="color:#9aa5b1">· TTL '+esc(a.ttl)+'s</span>':"")+'</div>').join(""):empty(x.error||"No answer records"))+'</div>').join("");
}
export function renderIp(r){
 if(!r.data){$("ipOutput").innerHTML=empty(r.error||"No public IP context available.");return}
 const d=r.data,c=d.connection||{};
 $("ipOutput").innerHTML='<div class="data-list">'+row("IP address",d.ip)+row("IP version",d.type)+row("Country",d.country)+row("Region",d.region)+row("City",d.city)+row("ISP",c.isp)+row("Organisation",c.org)+row("ASN",c.asn)+row("Timezone",d.timezone)+'</div>';
}
export function renderTimeline(a,e){
 $("timelineOutput").textContent=e?"URL parsed locally → heuristic indicators evaluated → DNS and RDAP queried → public IP context checked where available.":"URL parsed locally → heuristic indicators evaluated. External enrichment was not requested.";
}
export function renderReputationLinks(a,e){
 const q=encodeURIComponent(a.normalizedUrl);
 $("reputationLinks").innerHTML='<a target="_blank" rel="noopener noreferrer" href="https://www.virustotal.com/gui/search/'+q+'">Check with VirusTotal ↗</a><a target="_blank" rel="noopener noreferrer" href="https://transparencyreport.google.com/safe-browsing/search?url='+q+'">Google Safe Browsing ↗</a><a target="_blank" rel="noopener noreferrer" href="https://urlhaus.abuse.ch/browse.php?search='+q+'">URLhaus ↗</a>';
}
export function renderHistory(items,open){
 const host=$("historyList");
 if(!items.length){host.innerHTML='<p class="empty-history">Your recent investigations will appear here.</p>';return}
 host.innerHTML=items.map(x=>'<button class="history-item" data-case="'+esc(x.caseId)+'"><span><span class="history-host">'+esc(x.analysis.hostname)+'</span><br><span class="history-meta">'+esc(x.caseId)+'</span></span><span class="history-meta">'+x.analysis.riskScore+'/100 · '+severityLabel(x.analysis.severity)+'　→</span></button>').join("");
 host.querySelectorAll("button").forEach(b=>b.addEventListener("click",()=>open(b.dataset.case)));
}
export function updateMetrics(items){$("metricScans").textContent=String(items.length).padStart(2,"0");$("metricHigh").textContent=String(items.filter(x=>["high","critical"].includes(x.analysis.severity)).length).padStart(2,"0")}
export function updateClock(){const d=new Date();$("clock").textContent=d.toLocaleTimeString([],{hour:"2-digit",minute:"2-digit"});$("dateLabel").textContent=d.toLocaleDateString([],{day:"numeric",month:"short"})}
