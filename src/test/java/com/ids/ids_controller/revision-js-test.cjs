const fs=require('node:fs'),vm=require('node:vm'),assert=require('node:assert/strict'),path=require('node:path');
const dir=path.join(__dirname,'../src/main/resources/templates');
const lab=fs.readFileSync(path.join(dir,'laboratory.html'),'utf8');
const script=lab.match(/<script th:inline="none">([\s\S]*?)<\/script>/)[1];
assert.ok(lab.includes('src="/js/ids-security.js"'));
assert.ok(script.includes("await idsFetch('/laboratory/api/'"));
assert.ok(script.includes('f.size>1048576'));
const controls=new Map();
function element(){return {value:'',children:[],textContent:'',dataset:{},addEventListener(){},append(x){this.children.push(x)},replaceChildren(){this.children=[]},insertRow(){const r=element();this.children.push(r);return r},insertCell(){const c=element();this.children.push(c);return c}}}
const sandbox={document:{getElementById(id){if(!controls.has(id))controls.set(id,element());return controls.get(id)},createElement:element}};
vm.createContext(sandbox);
// Execute production script before initial asynchronous loading; handlers are registered.
const startup='action(async()=>{await loadProfile();await loadFiles();});';
assert.ok(script.includes(startup));
vm.runInContext(script.replace(startup,''),sandbox);
vm.runInContext(`$('sensor').value='lab';profile={'172.16.0.103:ACTIVE_FLOWS':{count:246,mean:0.04,m2:9.59}};chooseStoredProfile();renderProfile();`,sandbox);
assert.equal(controls.get('sensor').value,'172.16.0.103');
assert.equal(controls.get('features').children[4].children[1].children[0].value,246);
assert.equal(controls.get('features').children[4].children[2].children[0].value,0.04);
vm.runInContext(`profile['lab:SYNS_PER_SEC']={count:42,mean:0,m2:0};$('sensor').value='lab';chooseStoredProfile();renderProfile();`,sandbox);
assert.equal(controls.get('sensor').value,'lab');
vm.runInContext(`profile={};chooseStoredProfile();renderProfile();`,sandbox);
assert.ok(controls.get('profileInfo').textContent.includes('Brak zapisanego profilu'));
const sensors=fs.readFileSync(path.join(dir,'sensors.html'),'utf8');
assert.equal((sensors.match(/prob > 0 && prob >= attackThreshold/g)||[]).length,2);
assert.equal((sensors.match(/prob > attackThreshold/g)||[]).length,0);
const pred=vm.runInNewContext('(prob,attackThreshold)=>prob > 0 && prob >= attackThreshold');
assert.equal(pred(100,100),true);assert.equal(pred(99.99,100),false);assert.equal(pred(0,0),false);assert.equal(pred(60,60),true);
console.log('PASS: merged laboratory inline directive, CSRF integration, import limit, profile selection/rendering (mock DOM), threshold comparisons');
