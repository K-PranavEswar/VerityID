import {
  JsonRpcProvider,
  Wallet,
  ContractFactory,
  hexlify,
  randomBytes,
  keccak256,
} from "ethers";
import { readFileSync, writeFileSync, mkdirSync, existsSync } from "node:fs";
import { dirname, join } from "node:path";
import dotenv from "dotenv";
dotenv.config({ path: "../.env", quiet: true });
const provider = new JsonRpcProvider(
  process.env.BLOCKCHAIN_RPC_URL || "http://127.0.0.1:8545",
);
const chain = await provider.getNetwork();
if (chain.chainId !== 31337n)
  throw Error("This deployment script supports local chain 31337 only.");
const path = process.env.BLOCKCHAIN_DEPLOYMENT || "deployments/local.json";
if (existsSync(path) && !process.argv.includes("--new-registry")) {
  const old = JSON.parse(readFileSync(path));
  if ((await provider.getCode(old.contract_address)) !== "0x")
    throw Error(
      "A deployment already exists. Use --new-registry only when intentionally creating a new registry.",
    );
}
const signer = new Wallet(process.env.BLOCKCHAIN_PRIVATE_KEY, provider);
const artifact = JSON.parse(
  readFileSync(
    "artifacts/contracts/VerityIDCredentialRegistry.sol/VerityIDCredentialRegistry.json",
  ),
);
const instance = hexlify(randomBytes(32));
const contract = await new ContractFactory(
  artifact.abi,
  artifact.bytecode,
  signer,
).deploy(signer.address, signer.address, instance);
await contract.waitForDeployment();
const receipt = await contract.deploymentTransaction().wait();
const address = await contract.getAddress();
// Read at the mined block. A preflight "latest" lookup may still cache empty
// code when a fresh Hardhat process reuses the previous address.
const runtime = await provider.getCode(address, receipt.blockNumber);
if (
  receipt.status !== 1 ||
  runtime === "0x" ||
  receipt.contractAddress !== address
)
  throw Error("Registry deployment is not confirmed.");
const data = {
  network: "Hardhat local",
  chain_id: Number(chain.chainId),
  contract_address: address,
  deployment_id: instance,
  block_number: receipt.blockNumber,
  block_hash: receipt.blockHash,
  transaction_hash: receipt.hash,
  code_hash: keccak256(runtime),
  issuer_address: signer.address,
  abi: artifact.abi,
};
mkdirSync(dirname(path), { recursive: true });
writeFileSync(path, JSON.stringify(data, null, 2));
writeFileSync(
  join(dirname(path), "VerityIDCredentialRegistry.abi.json"),
  JSON.stringify(artifact.abi, null, 2),
);
console.log(
  JSON.stringify(
    {
      contract_address: address,
      transaction_hash: receipt.hash,
      block_number: receipt.blockNumber,
    },
    null,
    2,
  ),
);
provider.destroy();
