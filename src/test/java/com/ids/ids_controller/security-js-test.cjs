const fs = require('node:fs');
const vm = require('node:vm');
const assert = require('node:assert/strict');
const path = require('node:path');
(async()=>{
  const requests=[];let redirected='';let expired=false;
  const sandbox={ URL, Headers, Error, location:{origin:'http://localhost:8080',assign:x=>{redirected=x}},alert:()=>{},
    fetch:async (url, opts)=>{requests.push([String(url),opts]);if(String(url)==='/auth/csrf')return expired?{ok:false,status:401,redirected:false}:{ok:true,status:200,redirected:false,json:async()=>({headerName:'X-CSRF-TOKEN',token:'test-token'})};return {ok:true,status:200,redirected:false};}};
  vm.createContext(sandbox);vm.runInContext(fs.readFileSync(path.join(__dirname,'../src/main/resources/static/js/ids-security.js'),'utf8'),sandbox);
  await sandbox.idsFetch('/dashboard/threshold');assert.equal(requests.length,1);assert.equal(requests[0][1].headers.has('X-CSRF-TOKEN'),false);
  await sandbox.idsFetch('/dashboard/threshold',{method:'POST',headers:{'Content-Type':'application/json'},body:'{}'});assert.equal(requests.length,3);assert.equal(requests[2][1].headers.get('X-CSRF-TOKEN'),'test-token');assert.equal(requests[2][1].headers.get('Content-Type'),'application/json');
  await assert.rejects(sandbox.idsFetch('https://external.example/',{method:'POST'}));assert.equal(requests.length,3);
  expired=true;await assert.rejects(sandbox.idsFetch('/dashboard/threshold',{method:'POST'}));assert.equal(redirected,'/login');assert.equal(requests.length,4);
  console.log('PASS: JS mock: GET, POST with CSRF, same-origin restriction, expired session');
})().catch(e=>{console.error(e);process.exit(1)});
