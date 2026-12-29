import {spawnSync} from 'node:child_process';
import {mkdirSync,existsSync,readFileSync,writeFileSync,copyFileSync} from 'node:fs';
import {createHash,randomBytes} from 'node:crypto';
import {resolve} from 'node:path';
const version='2.0.0', root=resolve('artifacts',version);
if(existsSync(root+'/manifest.json'))throw Error('This circuit version is already published. Verify it or use a new version; do not overwrite verification keys.');
mkdirSync(root,{recursive:true});
const run=(file,args)=>{const r=spawnSync(process.execPath,[file,...args],{stdio:'inherit',windowsHide:true});if(r.status!==0)throw Error('Cryptographic build step failed')};
const cli='node_modules/snarkjs/build/cli.cjs';
const names=['credential_ownership','age_verification','credential_binding'];
for(const name of names){
 const out=root+'/'+name;mkdirSync(out,{recursive:true});
 console.log('Compiling '+name);
 run('scripts/compile.cjs',['circuits/'+name+'.circom','--r1cs','--wasm','--sym','--O2','-o',out]);
 copyFileSync(out+'/'+name+'.r1cs',out+'/circuit.r1cs');
 copyFileSync(out+'/'+name+'_js/'+name+'.wasm',out+'/circuit.wasm');
 run(cli,['r1cs','info',out+'/circuit.r1cs']);
}
console.log('Preparing development-only Powers of Tau');
run(cli,['powersoftau','new','bn128','12',root+'/pot_0.ptau']);
run(cli,['powersoftau','contribute',root+'/pot_0.ptau',root+'/pot_1.ptau','--name=Local development contribution','-e='+randomBytes(64).toString('hex')]);
run(cli,['powersoftau','prepare','phase2',root+'/pot_1.ptau',root+'/pot_final.ptau']);
run(cli,['powersoftau','verify',root+'/pot_final.ptau']);
const manifest={version,schema:2,curve:'bn128',development_only:true,circuits:{}};
for(const name of names){
 const out=root+'/'+name;console.log('Groth16 setup '+name);
 run(cli,['groth16','setup',out+'/circuit.r1cs',root+'/pot_final.ptau',out+'/circuit_0.zkey']);
 run(cli,['zkey','contribute',out+'/circuit_0.zkey',out+'/circuit_final.zkey','--name=Local phase 2 contribution','-e='+randomBytes(64).toString('hex')]);
 run(cli,['zkey','verify',out+'/circuit.r1cs',root+'/pot_final.ptau',out+'/circuit_final.zkey']);
 run(cli,['zkey','export','verificationkey',out+'/circuit_final.zkey',out+'/verification_key.json']);
 const files={};
 for(const file of ['circuit.r1cs','circuit.wasm','circuit_final.zkey','verification_key.json']){
  const data=readFileSync(out+'/'+file);files[file]={sha256:createHash('sha256').update(data).digest('hex'),bytes:data.length};
 }
 manifest.circuits[name]={files,public_signals:['bindingTag','commitment','nonce','applicationContext','sessionContext','schema',...(name==='age_verification'?['cutoff']:name==='credential_binding'?['attributeBinding']:[])]};
}
writeFileSync(root+'/manifest.json',JSON.stringify(manifest,null,2));
console.log('Development artifacts published: '+root);

