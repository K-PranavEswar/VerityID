// Isolated test holder helper. Operational backend verification never invokes this script.
import {groth16} from 'snarkjs';
import {buildPoseidon} from 'circomlibjs';
let raw='';for await(const chunk of process.stdin)raw+=chunk;
const {circuit,input}=JSON.parse(raw);
const p=await buildPoseidon();
if(!input.commitment)input.commitment=p.F.toString(p([input.dob,input.holderSecret,input.schema,input.credentialContext].map(BigInt)));
const root=new URL('../artifacts/2.0.0/',import.meta.url);
try{
 const result=await groth16.fullProve(input,new URL(circuit+'/circuit.wasm',root).pathname.replace(/^\/([A-Za-z]:)/,'$1'),new URL(circuit+'/circuit_final.zkey',root).pathname.replace(/^\/([A-Za-z]:)/,'$1'),undefined,undefined,{singleThread:true});
 console.log(JSON.stringify({proof:result.proof,public_signals:result.publicSignals,commitment:input.commitment}));process.exit(0);
}catch{console.log(JSON.stringify({error:'Witness constraints were not satisfied'}));process.exit(2)}

