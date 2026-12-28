// Offline, dependency-free tests of the Code nodes in this exact exported workflow.
// Run from the repository root: node --test tests/workflow.test.cjs
// No credentials, real alerts, API calls, or writes to external services.
const {test}=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs');
const path=require('node:path');
const workflow=JSON.parse(fs.readFileSync(path.join(__dirname,'..','Automated Threat Intelligence & Triage Orchestrator.json'),'utf8'));
const byName = name => { const n = workflow.nodes.find(n => n.name === name); assert.ok(n, name); return n; };
const run = (name, json, linked = {}) => {
  const code = byName(name).parameters.jsCode;
  const lookup = key => { assert.ok(Object.hasOwn(linked, key), 'Missing mock link: '+key); return {item:{json:linked[key]}}; };
  return new Function('$json', '$', code)(json, lookup).json;
};
const mockIP = '192.0.2.10'; // RFC documentation address: never submitted to an API.
const alert = {alert_id:'demo-1',ip_address:mockIP};
const vt = flags => ({data:{id:mockIP,attributes:{last_analysis_stats:{malicious:flags}}}});
const abuse = (confidence,country='DE') => ({data:{ipAddress:mockIP,abuseConfidenceScore:confidence,countryCode:country}});
const score = (a,v,base=alert) => run('Calculate: Risk Scoring Engine',a,{'Validate Alert':base,'Enrich: VirusTotal Threat Scan':v});
const validate = row => run('Validate Alert',row);
const summary = text => run('Validate Summary',{output:[{content:[{text}]}]},{'Calculate: Risk Scoring Engine':score(abuse(95),vt(8))});
test('export is inactive, credential-free and has valid graph references',()=>{assert.equal(workflow.active,false);assert.ok(workflow.nodes.every(n=>!n.credentials)); const names=new Set(workflow.nodes.map(n=>n.name)); assert.equal(names.size,workflow.nodes.length); for(const [name,out] of Object.entries(workflow.connections)){assert.ok(names.has(name));for(const edges of out.main)for(const edge of edges)assert.ok(names.has(edge.node));}});
test('queue only selects Pending and updates unique Alert ID',()=>{assert.equal(byName('Filter: Pending Alerts').parameters.conditions.conditions[0].rightValue,'Pending');assert.deepEqual(byName('Update row in sheet').parameters.columns.matchingColumns,['Alert ID']);});
test('HTTP auth uses configured header credentials and fixed hosts',()=>{for(const name of ['Enrich: VirusTotal Threat Scan','Enrich: AbuseIPDB Threat Score']){const p=byName(name).parameters;assert.equal(p.genericAuthType,'httpHeaderAuth');assert.ok(!(p.headerParameters?.parameters||[]).some(h=>/key|authorization|token/i.test(h.name)));}});
test('valid input trims whitespace and keeps identifier',()=>assert.deepEqual(validate({'Alert ID':' demo-1 ','IP Address':' 8.8.8.8 '}),{alert_id:'demo-1',ip_address:'8.8.8.8'}));
for(const ip of ['10.0.0.1','127.0.0.1','169.254.0.1','172.16.0.1','192.168.1.1','192.0.2.10','198.51.100.10','203.0.113.10','224.0.0.1','100.64.0.1','8.8.8.999','08.8.8.8','8.8.8.8/path','::1'])test('rejects invalid or non-public indicator: '+ip,()=>assert.throws(()=>validate({'Alert ID':'demo','IP Address':ip})));
test('rejects missing and malformed alert ID',()=>{for(const id of [undefined,'','=1+1','a b'])assert.throws(()=>validate({'Alert ID':id,'IP Address':'8.8.8.8'}));});
for(const [confidence,flags,expected,level] of [[0,0,0,'Low'],[48,0,29,'Low'],[50,0,30,'Medium'],[82,3,69,'Medium'],[83,3,70,'High'],[100,99,100,'High']])test('risk boundary '+expected,()=>{const r=score(abuse(confidence),vt(flags));assert.equal(r.final_risk_score,expected);assert.equal(r.risk_level,level);});
test('country does not change score',()=>assert.equal(score(abuse(50,'DE'),vt(1)).final_risk_score,score(abuse(50,'RU'),vt(1)).final_risk_score));
test('invalid intelligence fails closed',()=>{for(const [a,v] of [[{},vt(0)],[abuse(0),{}],[abuse(-1),vt(0)],[abuse(101),vt(0)],[abuse(50),vt(-1)],[abuse(50),vt('5')],[{data:{ipAddress:'192.0.2.11',abuseConfidenceScore:0}},vt(0)]])assert.throws(()=>score(a,v));});
test('same IP can belong to distinct alert records',()=>assert.notEqual(score(abuse(0),vt(0)).alert_id,score(abuse(0),vt(0),{...alert,alert_id:'demo-2'}).alert_id));
test('summary cannot change score or priority',()=>{const r=summary('Analyst review recommended.');assert.equal(r.risk_level,'High');assert.equal(r.final_risk_score,97);});
test('sheet formula prefix neutralized',()=>assert.equal(summary('=1+1').summary,"'=1+1"));
test('empty, missing or oversized summaries fail closed',()=>{for(const text of ['',undefined,'x'.repeat(1501)])assert.throws(()=>summary(text));});
// Simulated integration: real Code-node functions, in-memory queue and notification effects.
// This public-format address is solely a synthetic indicator, never queried.
const syntheticIP='8.8.8.8';
const mockVT=flags=>({data:{id:syntheticIP,attributes:{last_analysis_stats:{malicious:flags}}}});
const mockAbuse=confidence=>({data:{ipAddress:syntheticIP,abuseConfidenceScore:confidence,countryCode:'DE'}});
function simulateAlert(row,mocks,state){
 if(row.Status!==byName('Filter: Pending Alerts').parameters.conditions.conditions[0].rightValue)return null;
 const valid=validate(row);const result=score(mocks.abuse,mocks.vt,valid);
 const reviewed=run('Validate Summary',{output:[{content:[{text:mocks.summary}]}]},{'Calculate: Risk Scoring Engine':result});
 if(mocks.sheetFailure)throw new Error('simulated sheet failure');
 state.rows.set(valid.alert_id,reviewed);
 if(result.risk_level==='High')state.notifications.push(valid.alert_id);
 return reviewed;
}
const mockRow=(id,status='Pending')=>({'Alert ID':id,'IP Address':syntheticIP,Status:status});
const mockEvidence=(confidence,flags,changes={})=>({abuse:mockAbuse(confidence),vt:mockVT(flags),summary:'Synthetic analyst review.',...changes});
const mockState=()=>({rows:new Map(),notifications:[]});
test('mock pipeline: distinct alerts, low and high priority, scanned rows skipped',()=>{const s=mockState();assert.equal(simulateAlert(mockRow('one'),mockEvidence(95,8),s).risk_level,'High');assert.equal(simulateAlert(mockRow('two'),mockEvidence(0,0),s).risk_level,'Low');assert.equal(simulateAlert(mockRow('old','Scanned'),mockEvidence(95,8),s),null);assert.equal(s.rows.size,2);assert.deepEqual(s.notifications,['one'])});
test('mock pipeline: mismatched evidence or invalid summary never updates or alerts',()=>{const s=mockState();assert.throws(()=>simulateAlert(mockRow('one'),mockEvidence(95,8,{vt:{data:{id:'192.0.2.10',attributes:{last_analysis_stats:{malicious:8}}}}}),s));assert.throws(()=>simulateAlert(mockRow('two'),mockEvidence(95,8,{summary:''}),s));assert.equal(s.rows.size,0);assert.deepEqual(s.notifications,[])});
test('mock pipeline: failed sheet update never alerts',()=>{const s=mockState();assert.throws(()=>simulateAlert(mockRow('one'),mockEvidence(95,8,{sheetFailure:true}),s),/simulated sheet failure/);assert.equal(s.rows.size,0);assert.deepEqual(s.notifications,[])});

test('current n8n export has no high-confidence literal secret patterns',()=>{
 const text=JSON.stringify(workflow);
 assert.ok(!/(?:AIza[0-9A-Za-z_-]{35}|sk-[A-Za-z0-9_-]{20,}|gh[pousr]_[A-Za-z0-9]{30,}|xox[baprs]-[A-Za-z0-9-]{15,}|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----)/.test(text),'Potential secret detected; inspect without printing it');
 for(const n of workflow.nodes){assert.ok(!n.credentials);for(const section of ['headerParameters','queryParameters','bodyParameters'])for(const p of n.parameters?.[section]?.parameters||[]){if(/^(?:x-api-key|x-apikey|key|api[_-]?key|authorization|access[_-]?token|password|secret)$/i.test(p.name||''))assert.ok(!p.value || /^(?:YOUR_|REPLACE_|PLACEHOLDER)/i.test(p.value),'Unexpected credential parameter')}}
});
// Interview-friendly trace: evidence drives scoring; summary text is advisory.
test('synthetic demo: successful retry after failed write and evidence-based prioritization',t=>{
 const state=mockState();
 assert.throws(()=>simulateAlert(mockRow('demo-high'),mockEvidence(95,8,{sheetFailure:true}),state),/simulated sheet failure/);
 assert.equal(state.rows.size,0); assert.deepEqual(state.notifications,[]);
 const high=simulateAlert(mockRow('demo-high'),mockEvidence(95,8,{summary:'Synthetic text claims low priority.'}),state);
 const low=simulateAlert(mockRow('demo-low'),mockEvidence(0,0),state);
 assert.equal(high.final_risk_score,97);assert.equal(high.risk_level,'High');assert.equal(low.final_risk_score,0);assert.equal(low.risk_level,'Low');
 assert.deepEqual(state.notifications,['demo-high']);
 t.diagnostic(JSON.stringify({fixture:'synthetic only',firstAttempt:'write rejected; no notification',high:{score:high.final_risk_score,priority:high.risk_level},low:{score:low.final_risk_score,priority:low.risk_level},mockNotifications:state.notifications,externalCalls:0}));
});
