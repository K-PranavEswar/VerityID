// Creates a separate registry for browser verification on the local node.
import {JsonRpcProvider,Wallet,ContractFactory,hexlify,randomBytes,keccak256} from 'ethers';
import {readFileSync,writeFileSync} from 'node:fs';
import dotenv from 'dotenv';
dotenv.config({path:'../.env',quiet:true});
const provider=new JsonRpcProvider(process.env.BLOCKCHAIN_RPC_URL||'http://127.0.0.1:8545',undefined,{cacheTimeout:-1});
if((await provider.getNetwork()).chainId!==31337n)throw Error('Only the local chain is supported');
const wallet=Wallet.createRandom().connect(provider);
await provider.send('hardhat_setBalance',[wallet.address,'0x3635c9adc5dea00000']);
const a=JSON.parse(readFileSync('artifacts/contracts/VerityIDCredentialRegistry.sol/VerityIDCredentialRegistry.json'));
const instance=hexlify(randomBytes(32));
const c=await new ContractFactory(a.abi,a.bytecode,wallet).deploy(wallet.address,wallet.address,instance);
await c.waitForDeployment();const r=await c.deploymentTransaction().wait();const address=await c.getAddress();
writeFileSync(process.argv[2],JSON.stringify({network:'Hardhat browser test',chain_id:31337,contract_address:address,deployment_id:instance,block_number:r.blockNumber,block_hash:r.blockHash,transaction_hash:r.hash,code_hash:keccak256(await provider.getCode(address)),issuer_address:wallet.address,abi:a.abi}));
writeFileSync(process.argv[3],wallet.privateKey,{mode:0o600});
provider.destroy();

