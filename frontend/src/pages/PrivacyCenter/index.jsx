import {useEffect,useRef,useState} from 'react';
import {Link} from 'react-router-dom';
import {Resource,Table,Details} from '../../components/Data';
import {api,problem} from '../../services/api';
import {exportVault,importVault,downloadVault} from '../../services/zk/vault';
const labels={verified_identity:'Prove verified identity',age_over_18:'Prove age eligibility (18+)',credential_validity:'Verify credential validity with possession'};
export default function PrivacyCenter(){
 const [vault,setVault]=useState(null),[message,msg]=useState(''),[busy,setBusy]=useState(false),[tick,bump]=useState(0),[request,setRequest]=useState(null),[result,setResult]=useState(null),[claim,setClaim]=useState('verified_identity'),[external,setExternal]=useState('');
 const worker=useRef(null);
 useEffect(()=>()=>{worker.current?.terminate()},[]);
 async function prove(data){
  msg('Starting the private proof worker');
  worker.current?.terminate();
  return new Promise((resolve,reject)=>{
   const w=new Worker(new URL('../../services/zk/proof.worker.js',import.meta.url),{type:'module'});worker.current=w;
   const timer=setTimeout(()=>{w.terminate();reject(Error('Proof generation timed out. Cancel the pending enrollment before trying again.'))},120000);
   w.onmessage=({data:r})=>{if(r.stage)msg(r.stage);if(r.error){clearTimeout(timer);w.terminate();reject(Error(r.error))}if(r.done){clearTimeout(timer);w.terminate();resolve(r)}};
   w.onerror=()=>{clearTimeout(timer);w.terminate();reject(Error('The browser proof worker could not start.'))};
   w.onmessageerror=()=>{clearTimeout(timer);w.terminate();reject(Error('The local proof worker response could not be read.'))};
   w.postMessage(data);
  });
 }
 async function enroll(e){
  e.preventDefault();setBusy(true);setResult(null);
  const form=e.currentTarget,pass=new FormData(form).get('passphrase');form.reset();
  try{
   const {data:o}=await api.post('/zk/issuance/offers');
   const generated=await prove({operation:'issuance',offer:o,circuit:'credential_binding'});
   const backup=await exportVault(generated.vault,pass);
   downloadVault(backup,generated.vault.credential_reference);setVault(generated.vault);
   const {data}=await api.post('/zk/issuance/'+o.reference+'/proof',{proof:generated.proof,public_signals:generated.public_signals,circuit_version:o.circuit_version,generation_duration:generated.generation_duration});
   msg(data.message+' Save the downloaded encrypted holder backup.');bump(v=>v+1);
  }catch(e){msg(e.response?problem(e):e.message)}finally{setBusy(false)}
 }
 async function generate(){
  setBusy(true);setResult(null);
  try{
   if(!vault)throw Error('Unlock your encrypted holder backup first.');
   const generated=await prove({operation:'claim',vault,challenge:request,circuit:request.circuit,credentialReference:vault.credential_reference});
   const {data}=await api.post('/zk/verify',{challenge_reference:request.challenge_reference,verification_session_reference:request.verification_session_reference,
    circuit_version:request.circuit_version,proof:generated.proof,public_signals:generated.public_signals,generation_duration:generated.generation_duration});
   setResult(data);msg('Verification completed. The private witness stayed in this browser.');setRequest(null);bump(v=>v+1);
  }catch(e){msg(e.response?problem(e):e.message)}finally{setBusy(false)}
 }
 return <><p>Prove a claim without submitting your date of birth or holder secret. The verifier receives a proof, a stable credential commitment and the request context. Commitments can be linked across presentations.</p>
 <p><Link className="textlink" to="/workspace/security-center">Verify MFA in Security Center</Link> before creating a holder credential.</p>{message&&<p role="status">{message}</p>}
 <section className="panel"><h3>Local holder credential</h3><p>{vault?'An encrypted backup is unlocked in this page’s memory.':'No holder credential is unlocked.'}</p>
 <form onSubmit={async e=>{e.preventDefault();const form=e.currentTarget,values=new FormData(form);setBusy(true);try{setVault(await importVault(values.get('file'),values.get('password')));msg('Holder backup unlocked locally.')}catch{msg('The backup or passphrase could not be verified.')}finally{form.reset();setBusy(false)}}}>
 <label>Encrypted holder backup<input type="file" name="file" accept=".json,application/json" required/></label><label>Backup passphrase<input type="password" name="password" minLength={12} required autoComplete="off"/></label><button className="button" disabled={busy}>Unlock backup locally</button></form>
 {vault&&<button className="button" disabled={busy} onClick={()=>{worker.current?.terminate();setVault(null);setRequest(null);msg('Local credential locked.')}}>Lock local credential</button>}
 <details><summary>Create or reissue a version 2 holder credential</summary><p>Your identity must be approved. A new on-chain reference is issued only after an administrator reviews your binding proof. Existing credentials keep their history. Lost secrets require administrator revocation and reissuance; VerityID cannot recover a holder secret.</p>
 <form onSubmit={enroll}><label>New backup passphrase<input name="passphrase" type="password" required minLength={12} autoComplete="new-password"/></label><p>Use a unique passphrase and keep the downloaded encrypted backup privately. Neither the passphrase nor the holder secret is sent to VerityID.</p><button disabled={busy} className="button primary">Create encrypted backup and binding proof</button></form></details></section>
 <Resource key={'offers'+tick} path="/zk/issuance/mine">{rows=>rows.length>0&&<section className="panel"><h3>Enrollment requests</h3><Table rows={rows} columns={['credential_reference','status','expires_at']} action={r=>['Pending proof','Awaiting approval'].includes(r.status)&&<button className="smallbutton" disabled={busy} onClick={async()=>{try{await api.post('/zk/issuance/'+r.reference+'/cancel');bump(v=>v+1)}catch(e){msg(problem(e))}}}>Cancel request</button>}/></section>}</Resource>
 <Resource key={'credentials'+tick} path="/zk/credentials">{rows=><section className="panel"><h3>My digital credentials</h3><Table rows={rows} columns={['credential_reference','schema_version','issuer_address','verification_status','expires_at']}/><p>Version 1 credentials support status checks. Version 2 credentials support the possession and age circuits.</p><div className="actions"><label>Verification claim<select value={claim} onChange={e=>setClaim(e.target.value)} aria-label="Verification claim">{Object.entries(labels).map(([v,label])=><option value={v} key={v}>{label}</option>)}</select></label><button className="button" disabled={busy||!vault} onClick={async()=>{try{const r=await api.post('/zk/challenges',{credential_reference:vault.credential_reference,requested_claim:claim});setRequest(r.data);setResult(null)}catch(e){msg(problem(e))}}}>Review verification request</button></div></section>}</Resource>
 <section className="panel"><h3>Request from a registered application</h3><label>Challenge reference<input value={external} onChange={e=>setExternal(e.target.value)} maxLength={100}/></label><button className="button" disabled={busy||!external} onClick={async()=>{try{setRequest((await api.get('/zk/challenges/'+encodeURIComponent(external))).data);setResult(null)}catch(e){msg(problem(e))}}}>Review application request</button></section>
 {request&&<section className="panel"><h3>Confirm the verification purpose</h3><Details data={request} keys={['application_id','audience','claim','expires_at','circuit_version']}/><p>Shared: claim, public commitment, challenge, application/session context and proof. Private: date of birth, holder secret and opening values. Age eligibility is proven mathematically; current validity is checked against Ethereum. This does not authorize access to someone else’s account.</p><button className="button primary" disabled={busy||!vault||request.status!=='Pending'} onClick={generate}>Generate Proof</button><button className="button" disabled={busy} onClick={()=>setRequest(null)}>Cancel</button></section>}
 {result&&<section className="panel"><h3>Verification result</h3><Details data={result} keys={Object.keys(result)}/></section>}
 <section className="panel"><h3>Verification history</h3><Resource key={'history'+tick} path="/zk/history">{data=><Table rows={data.records}/>}</Resource></section></>;
}

