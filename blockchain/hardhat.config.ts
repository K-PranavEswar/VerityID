import "dotenv/config";
export default {
 solidity: {version:"0.8.28",settings:{optimizer:{enabled:true,runs:200},evmVersion:"cancun"}},
 networks:{local:{type:"edr-simulated",chainType:"l1",chainId:31337,throwOnTransactionFailures:false,
 ...(process.env.HARDHAT_MNEMONIC?{accounts:{mnemonic:process.env.HARDHAT_MNEMONIC}}:{})}}
};

