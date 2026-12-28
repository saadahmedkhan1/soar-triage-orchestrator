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
