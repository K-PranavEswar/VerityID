import {groth16} from 'snarkjs';
import {buildPoseidon} from 'circomlibjs';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
let raw='';for await(const chunk of process.stdin){raw+=chunk;if(raw.length>64000)throw Error('Input too large')}
try{
 const body=JSON.parse(raw);
 if(body.operation==='attribute_binding'){
  const p=await buildPoseidon();console.log(JSON.stringify({value:p.F.toString(p(body.values.map(BigInt)))}));
 }else{
  if(!['credential_binding','credential_ownership','age_verification'].includes(body.circuit))throw Error('Unknown circuit');
  const root=new URL('../artifacts/2.0.0/',import.meta.url);
  const vk=readFileSync(body.verification_key_path || new URL(body.circuit+'/verification_key.json',root));
  if(createHash('sha256').update(vk).digest('hex')!==body.verification_key_hash)throw Error('Verification key mismatch');
  const valid=await groth16.verify(JSON.parse(vk),body.public_signals,body.proof);
  console.log(JSON.stringify({valid:valid===true}));
 }
 process.exit(0);
}catch{console.log(JSON.stringify({valid:false}));process.exit(2)}

