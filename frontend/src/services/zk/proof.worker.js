import {groth16} from 'snarkjs';
import {buildPoseidon} from 'circomlibjs';
const randomScalar=()=>{const b=crypto.getRandomValues(new Uint8Array(16));return (BigInt('0x'+Array.from(b,x=>x.toString(16).padStart(2,'0')).join(''))||1n).toString()};
async function artifact(name,file,expected){
 const response=await fetch('/api/zk/artifacts/'+name+'/'+file,{credentials:'same-origin'});
 if(!response.ok)throw Error('Artifact unavailable');
 const buffer=await response.arrayBuffer();
 const hash=Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',buffer)),x=>x.toString(16).padStart(2,'0')).join('');
 if(hash!==expected)throw Error('Artifact integrity check failed');
 return new Uint8Array(buffer);
}
self.onmessage=async({data})=>{
 const started=performance.now();
 try{
  self.postMessage({stage:'Preparing the private witness locally'});
  const p=await buildPoseidon();
  let vault=data.vault, input, circuit=data.circuit;
  if(data.operation==='issuance'){
   const o=data.offer;
   vault={schema:2,credential_reference:o.credential_reference,dob:o.dob,holderSecret:randomScalar(),credentialContext:o.credential_context};
   const commitment=p.F.toString(p([vault.dob,vault.holderSecret,2,vault.credentialContext].map(BigInt)));
   vault.commitment=commitment;
   input={dob:vault.dob,holderSecret:vault.holderSecret,credentialContext:vault.credentialContext,issuerSalt:o.issuer_salt,
    commitment,nonce:o.nonce,applicationContext:o.application_context,sessionContext:o.session_context,schema:'2',attributeBinding:o.attribute_binding};
  }else{
   const c=data.challenge;
   if(vault.credential_reference!==data.credentialReference)throw Error('Wrong local credential');
   input={dob:vault.dob,holderSecret:vault.holderSecret,credentialContext:vault.credentialContext,commitment:c.commitment,
    nonce:c.nonce,applicationContext:c.application_context,sessionContext:c.session_context,schema:'2'};
   if(c.cutoff!==undefined)input.cutoff=String(c.cutoff);
  }
  self.postMessage({stage:'Downloading and checking proving artifacts'});
  const manifestResponse=await fetch('/api/zk/manifest/'+circuit,{credentials:'same-origin'});
  if(!manifestResponse.ok)throw Error('Circuit unavailable');
  const manifest=await manifestResponse.json();
  const [wasm,zkey]=await Promise.all([artifact(circuit,'circuit.wasm',manifest.files['circuit.wasm'].sha256),artifact(circuit,'circuit_final.zkey',manifest.files['circuit_final.zkey'].sha256)]);
  self.postMessage({stage:'Generating the Groth16 proof in this browser'});
  const result=await groth16.fullProve(input,wasm,zkey,undefined,undefined,{singleThread:true});
  self.postMessage({done:true,proof:result.proof,public_signals:result.publicSignals,vault:data.operation==='issuance'?vault:undefined,generation_duration:performance.now()-started});
 }catch{
  self.postMessage({error:'Proof generation failed. Check claim eligibility, the local credential and artifact availability. No private witness was submitted.'});
 }
};

