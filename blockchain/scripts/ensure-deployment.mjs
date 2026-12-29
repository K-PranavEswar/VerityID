import { Contract, JsonRpcProvider, Wallet, keccak256 } from 'ethers';
import { copyFileSync, existsSync, readFileSync } from 'node:fs';
import dotenv from 'dotenv';

dotenv.config({ path: '../.env', quiet: true });
const provider = new JsonRpcProvider(process.env.BLOCKCHAIN_RPC_URL || 'http://127.0.0.1:8545');
const path = process.env.BLOCKCHAIN_DEPLOYMENT || 'deployments/local.json';
let deploy = true;
try {
  if ((await provider.getNetwork()).chainId !== 31337n) {
    throw Error('Only the local development chain 31337 is supported.');
  }
  if (existsSync(path)) {
    const metadata = JSON.parse(readFileSync(path, 'utf8'));
    const code = await provider.getCode(metadata.contract_address);
    if (code !== '0x') {
      const contract = new Contract(metadata.contract_address, metadata.abi, provider);
      const block = await provider.getBlock(metadata.block_number);
      const signer = new Wallet(process.env.BLOCKCHAIN_PRIVATE_KEY).address;
      if (metadata.chain_id !== 31337 || keccak256(code) !== metadata.code_hash ||
          await contract.deploymentId() !== metadata.deployment_id ||
          block?.hash !== metadata.block_hash ||
          signer.toLowerCase() !== metadata.issuer_address.toLowerCase() ||
          !await contract.hasRole(await contract.ISSUER_ROLE(), signer)) {
        throw Error('The existing registry does not match configuration; no deployment was changed.');
      }
      deploy = false;
      console.log('Existing registry verified; deployment preserved.');
    } else {
      copyFileSync(path, `${path}.before-deploy-${Date.now()}.json`);
    }
  }
} finally {
  provider.destroy();
}
if (deploy) await import('./deploy.mjs');
