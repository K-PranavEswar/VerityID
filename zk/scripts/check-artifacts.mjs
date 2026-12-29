import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
const root='artifacts/2.0.0', m=JSON.parse(readFileSync(root+'/manifest.json'));
for(const [name,circuit] of Object.entries(m.circuits))for(const [file,expected] of Object.entries(circuit.files)){
 const bytes=readFileSync(root+'/'+name+'/'+file);
 if(createHash('sha256').update(bytes).digest('hex')!==expected.sha256||bytes.length!==expected.bytes)throw Error('Artifact mismatch: '+name+'/'+file);
}
console.log('All circuit artifact checksums verified.');

