import {test,after} from 'node:test';
import assert from 'node:assert/strict';
import {groth16} from 'snarkjs';
import {buildPoseidon} from 'circomlibjs';
import {readFileSync} from 'node:fs';
const p=await buildPoseidon(),root='artifacts/2.0.0/';
const input={dob:'19950610',holderSecret:'163478763829058239208398797112345',credentialContext:'883712987628918383',nonce:'993827263788329819',applicationContext:'177712893743',sessionContext:'17772633982',schema:'2'};
input.commitment=p.F.toString(p([input.dob,input.holderSecret,2,input.credentialContext].map(BigInt)));
async function proof(circuit,values){return groth16.fullProve(values,root+circuit+'/circuit.wasm',root+circuit+'/circuit_final.zkey',undefined,undefined,{singleThread:true})}
function key(circuit){return JSON.parse(readFileSync(root+circuit+'/verification_key.json'))}
test('valid ownership and challenge binding',async()=>{
 const r=await proof('credential_ownership',input);
 assert.equal(await groth16.verify(key('credential_ownership'),r.publicSignals,r.proof),true);
 for(const index of [1,2,3,4,5]){
  const changed=[...r.publicSignals];changed[index]=(BigInt(changed[index])+1n).toString();
  assert.equal(await groth16.verify(key('credential_ownership'),changed,r.proof),false);
 }
 assert.equal(await groth16.verify(key('age_verification'),r.publicSignals,r.proof),false);
});
test('age proof uses the full date and rejects an underage holder',async()=>{
 const r=await proof('age_verification',{...input,cutoff:'20081218'});
 assert.equal(await groth16.verify(key('age_verification'),r.publicSignals,r.proof),true);
 const young={...input,dob:'20150610',cutoff:'20081218'};
 young.commitment=p.F.toString(p([young.dob,young.holderSecret,2,young.credentialContext].map(BigInt)));
 await assert.rejects(proof('age_verification',young));
 const birthday={...input,dob:'20081219',cutoff:'20081218'};
 birthday.commitment=p.F.toString(p([birthday.dob,birthday.holderSecret,2,birthday.credentialContext].map(BigInt)));
 await assert.rejects(proof('age_verification',birthday));
});
test('wrong secret, altered attributes, zero secret and unsafe ranges are rejected',async()=>{
 await assert.rejects(proof('credential_ownership',{...input,holderSecret:'7'}));
 await assert.rejects(proof('credential_ownership',{...input,dob:'19950611'}));
 await assert.rejects(proof('credential_ownership',{...input,dob:'4294967297'}));
 await assert.rejects(proof('credential_ownership',{...input,holderSecret:'0'}));
});
test('issuance proof binds the issuer-verified attributes and private holder secret',async()=>{
 const issuerSalt='781223872638726348';
 const attributeBinding=p.F.toString(p([input.dob,issuerSalt,input.credentialContext].map(BigInt)));
 const r=await proof('credential_binding',{...input,issuerSalt,attributeBinding});
 assert.equal(await groth16.verify(key('credential_binding'),r.publicSignals,r.proof),true);
 const changed={...input,dob:'19850610',issuerSalt,attributeBinding};
 changed.commitment=p.F.toString(p([changed.dob,changed.holderSecret,2,changed.credentialContext].map(BigInt)));
 await assert.rejects(proof('credential_binding',changed));
 assert.equal(r.publicSignals.includes(input.dob),false);
 assert.equal(r.publicSignals.includes(input.holderSecret),false);
 assert.equal(r.publicSignals.includes(input.credentialContext),false);
});
after(async()=>{if(globalThis.curve_bn128)await globalThis.curve_bn128.terminate()});

