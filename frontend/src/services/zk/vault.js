const encoder=new TextEncoder(),decoder=new TextDecoder();
const iterations=310000;
function b64(bytes){return btoa(Array.from(bytes,b=>String.fromCharCode(b)).join(''))}
function bytes(value){return Uint8Array.from(atob(value),x=>x.charCodeAt(0))}
async function key(password,salt){
 const base=await crypto.subtle.importKey('raw',encoder.encode(password),'PBKDF2',false,['deriveKey']);
 return crypto.subtle.deriveKey({name:'PBKDF2',salt,iterations,hash:'SHA-256'},base,{name:'AES-GCM',length:256},false,['encrypt','decrypt']);
}
export async function exportVault(vault,password){
 if(password.length<12)throw Error('Use a backup passphrase of at least 12 characters.');
 const salt=crypto.getRandomValues(new Uint8Array(16)),iv=crypto.getRandomValues(new Uint8Array(12));
 const encrypted=await crypto.subtle.encrypt({name:'AES-GCM',iv,additionalData:encoder.encode('VerityID holder vault v1')},await key(password,salt),encoder.encode(JSON.stringify(vault)));
 return JSON.stringify({format:'verityid-holder-v1',iterations,salt:b64(salt),iv:b64(iv),ciphertext:b64(new Uint8Array(encrypted))});
}
export async function importVault(file,password){
 if(file.size>64000)throw Error('Invalid credential backup.');
 const v=JSON.parse(await file.text());
 if(v.format!=='verityid-holder-v1'||v.iterations!==iterations)throw Error('Unsupported credential backup.');
 const salt=bytes(v.salt),iv=bytes(v.iv);
 if(salt.length!==16||iv.length!==12)throw Error('Invalid credential backup.');
 const plain=await crypto.subtle.decrypt({name:'AES-GCM',iv,additionalData:encoder.encode('VerityID holder vault v1')},await key(password,salt),bytes(v.ciphertext));
 const result=JSON.parse(decoder.decode(plain));
 if(result.schema!==2||!/^0x[0-9a-f]{64}$/.test(result.credential_reference)||!/^\d{8}$/.test(result.dob)||!/^\d{1,39}$/.test(result.holderSecret)||!/^\d{1,39}$/.test(result.credentialContext))throw Error('Invalid credential backup.');
 return result;
}
export function downloadVault(content,reference){
 const url=URL.createObjectURL(new Blob([content],{type:'application/json'}));
 const link=document.createElement('a');link.href=url;link.download='verityid-holder-'+reference.slice(2,10)+'.json';link.click();setTimeout(()=>URL.revokeObjectURL(url),1000);
}

