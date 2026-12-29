import {Wallet} from 'ethers';
import {randomBytes} from 'node:crypto';
import {existsSync,writeFileSync,readFileSync,appendFileSync} from 'node:fs';
import dotenv from 'dotenv';
if(existsSync('.env')) {console.log('Local blockchain environment already exists; preserved.');process.exit(0);}
const wallet=Wallet.createRandom();
writeFileSync('.env','HARDHAT_MNEMONIC="'+wallet.mnemonic.phrase+'"\n',{flag:'wx',mode:0o600});
const path='../.env', existing=existsSync(path)?dotenv.parse(readFileSync(path)):{};
const entries={BLOCKCHAIN_RPC_URL:'http://127.0.0.1:8545',BLOCKCHAIN_CHAIN_ID:'31337',BLOCKCHAIN_PRIVATE_KEY:wallet.privateKey,BLOCKCHAIN_VERIFIER_KEY:randomBytes(32).toString('hex')};
appendFileSync(path,'\n'+Object.entries(entries).filter(([k])=>!existing[k]).map(([k,v])=>k+'='+v).join('\n')+'\n',{mode:0o600});
console.log('Created private local development configuration. No key was printed.');

