import {test} from 'node:test';
import assert from 'node:assert/strict';
import {network} from 'hardhat';
import {BrowserProvider,ContractFactory,randomBytes,hexlify,ZeroHash} from 'ethers';
import {readFileSync} from 'node:fs';
const artifact=JSON.parse(readFileSync('artifacts/contracts/VerityIDCredentialRegistry.sol/VerityIDCredentialRegistry.json'));
async function fixture(t){
 const connection=await network.create('local');
 const provider=new BrowserProvider(connection.provider,undefined,{cacheTimeout:-1});
 t.after(async()=>{provider.destroy();await connection.close()});
 const signer=await provider.getSigner(0),other=await provider.getSigner(1);
 const c=await new ContractFactory(artifact.abi,artifact.bytecode,signer).deploy(await signer.getAddress(),await signer.getAddress(),hexlify(randomBytes(32)));
 await c.waitForDeployment();
 const ref=hexlify(randomBytes(32)),commitment=hexlify(randomBytes(32));
 const expiry=(await provider.getBlock('latest')).timestamp+3600;
 return {c,ref,commitment,expiry,other,provider};
}
test('issue, verify, suspend, reactivate and permanently revoke',async t=>{
 const {c,ref,commitment,expiry}=await fixture(t);
 const receipt=await(await c.issueCredential(ref,commitment,expiry)).wait();
 assert.equal(c.interface.parseLog(receipt.logs[0]).name,'CredentialIssued');
 assert.equal(await c.verifyCredential(ref,commitment),true);
 assert.equal(await c.verifyCredential(ref,ZeroHash),false);
 await(await c.suspendCredential(ref)).wait();
 assert.equal(await c.isCredentialValid(ref),false);
 await(await c.reactivateCredential(ref)).wait();
 assert.equal(await c.isCredentialValid(ref),true);
 await(await c.revokeCredential(ref)).wait();
 assert.equal((await c.getCredential(ref)).status,3n);
 await assert.rejects(c.reactivateCredential(ref));
 await assert.rejects(c.issueCredential(ref,commitment,expiry));
});
test('reject unauthorized issuer and status changes',async t=>{
 const {c,ref,commitment,expiry,other}=await fixture(t);
 await assert.rejects(c.connect(other).issueCredential(ref,commitment,expiry));
 await(await c.issueCredential(ref,commitment,expiry)).wait();
 await assert.rejects(c.connect(other).suspendCredential(ref));
 await assert.rejects(c.connect(other).revokeCredential(ref));
 await(await c.grantRole(await c.ISSUER_ROLE(),await other.getAddress())).wait();
 await assert.rejects(c.connect(other).suspendCredential(ref));
});
test('reject zero identifiers, duplicates and invalid expiration',async t=>{
 const {c,ref,commitment,expiry}=await fixture(t);
 await assert.rejects(c.issueCredential(ZeroHash,commitment,expiry));
 await assert.rejects(c.issueCredential(ref,ZeroHash,expiry));
 await assert.rejects(c.issueCredential(ref,commitment,1));
 await(await c.issueCredential(ref,commitment,expiry)).wait();
 await assert.rejects(c.issueCredential(ref,commitment,expiry));
 assert.equal(await c.isCredentialValid(hexlify(randomBytes(32))),false);
});
test('expiration is enforced on-chain',async t=>{
 const {c,ref,commitment,expiry,provider}=await fixture(t);
 await(await c.issueCredential(ref,commitment,expiry)).wait();
 await provider.send('evm_increaseTime',[3601]);await provider.send('evm_mine',[]);
 assert.equal(await c.verifyCredential(ref,commitment),false);
 await(await c.suspendCredential(ref)).wait();
 await assert.rejects(c.reactivateCredential(ref));
});
test('issuer authorization is checked during verification',async t=>{
 const {c,ref,commitment,expiry}=await fixture(t);
 await(await c.issueCredential(ref,commitment,expiry)).wait();
 const owner=(await c.getCredential(ref)).issuer;
 await(await c.revokeRole(await c.ISSUER_ROLE(),owner)).wait();
 assert.equal(await c.isCredentialValid(ref),false);
});
test('on-chain ABI contains no personal identity or biometric fields',()=>{
 const methods=artifact.abi.filter(x=>x.name==='issueCredential');
 assert.deepEqual(methods[0].inputs.map(x=>x.type),['bytes32','bytes32','uint64']);
 const record=artifact.abi.find(x=>x.name==='getCredential').outputs[0].components;
 assert.deepEqual(record.map(x=>x.name),['commitment','issuer','issuedAt','expiresAt','status']);
});

