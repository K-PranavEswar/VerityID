// Real browser worker and encrypted-vault test, using fictional local witnesses.
import assert from 'node:assert/strict';
import {readFile,readdir} from 'node:fs/promises';
import {spawn} from 'node:child_process';
import {resolve} from 'node:path';
import {chromium} from 'playwright-core';
import {buildPoseidon} from 'circomlibjs';
import {groth16} from 'snarkjs';
const root=resolve('../zk/artifacts/2.0.0');
const manifest=JSON.parse(await readFile(resolve(root,'manifest.json'),'utf8'));
const p=await buildPoseidon();
const offer={credential_reference:'0x'+'ab'.repeat(32),dob:'19960601',credential_context:'123456',issuer_salt:'654321',nonce:'33',application_context:'44',session_context:'55'};
offer.attribute_binding=p.F.toString(p([offer.dob,offer.issuer_salt,offer.credential_context].map(BigInt)));
const browser=await chromium.launch({channel:'chrome',headless:true});
let preview;
try{
 const production=process.env.ZK_PRODUCTION==='1';
 let origin=process.env.ZK_BROWSER_ORIGIN||'http://127.0.0.1:5173';
 let workerURL='/src/services/zk/proof.worker.js?worker_file&type=module';
 if(production){
  origin='http://127.0.0.1:15175';
  let occupied=false;try{await fetch(origin);occupied=true}catch{}
  assert(!occupied,'Preview test port is already occupied');
  preview=spawn(process.execPath,['node_modules/vite/bin/vite.js','preview','--host','127.0.0.1','--port','15175','--strictPort'],{windowsHide:true,stdio:'ignore'});
  let ready=false;for(let i=0;i<100;i++){try{if((await fetch(origin)).ok){ready=true;break}}catch{}await new Promise(r=>setTimeout(r,100))}
  assert(ready,'Preview server did not start');
  workerURL='/assets/'+(await readdir('dist/assets')).find(n=>n.startsWith('proof.worker-')&&n.endsWith('.js'));
 }
 const context=await browser.newContext();
 await context.route('**/api/zk/**',async route=>{
  const parts=new URL(route.request().url()).pathname.split('/');
  if(parts[3]==='manifest')return route.fulfill({json:manifest.circuits[parts[4]]});
  if(parts[3]==='artifacts')return route.fulfill({body:await readFile(resolve(root,parts[4],parts[5])),contentType:'application/octet-stream'});
  return route.abort();
 });
 const page=await context.newPage();
 await context.route('**/zk-worker-test',route=>route.fulfill({contentType:'text/html',body:'<!doctype html><title>Isolated worker test</title>'}));
 await page.goto(origin+'/zk-worker-test');
 const result=await page.evaluate(async({offer,workerURL,production})=>{
  const worker=new Worker(workerURL,{type:'module'});
  const generated=await new Promise((resolve,reject)=>{
   const timer=setTimeout(()=>{worker.terminate();reject(Error('Worker timeout'))},90000);
   worker.onerror=e=>{clearTimeout(timer);worker.terminate();reject(Error(e.message))};
   worker.onmessage=({data})=>{if(data.done||data.error){clearTimeout(timer);worker.terminate();data.error?reject(Error(data.error)):resolve(data)}};
   worker.postMessage({operation:'issuance',circuit:'credential_binding',offer});
  });
  if(!production){
  const {exportVault,importVault}=await import('/src/services/zk/vault.js');
  const password='Fictional local vault passphrase';
  const backup=await exportVault(generated.vault,password);
  const file=new File([backup],'holder.json');
  const unlocked=await importVault(file,password);
  if(unlocked.holderSecret!==generated.vault.holderSecret)throw Error('Backup round trip failed');
  let refused=false;try{await importVault(file,'wrong passphrase')}catch{refused=true}
  if(!refused||backup.includes('holderSecret'))throw Error('Backup privacy failed');
  }
  return {proof:generated.proof,signals:generated.public_signals};
 },{offer,workerURL,production});
 const vk=JSON.parse(await readFile(resolve(root,'credential_binding/verification_key.json'),'utf8'));
 assert(await groth16.verify(vk,result.signals,result.proof));
 console.log(production?'Production bundle browser proof passed.':'Real browser worker proof and encrypted vault round-trip passed.');
}finally{
 await browser.close();
 if(preview)preview.kill();
 if(globalThis.curve_bn128)await globalThis.curve_bn128.terminate();
}
