// Hardhat's local chain starts empty on every restart. Only initialize the
// process we just started, never a different node already occupying the port.
import { spawn } from "node:child_process";
import { createInterface } from "node:readline";
import dotenv from "dotenv";

const config = dotenv.config({
  path: "../.env",
  quiet: true,
  processEnv: {},
}).parsed;
const rpc = new URL(
  process.env.BLOCKCHAIN_RPC_URL ||
    config?.BLOCKCHAIN_RPC_URL ||
    "http://127.0.0.1:8545",
);
const args = process.argv.slice(2);
const port = args.length ? args[1] : rpc.port;
if (
  (args.length && (args.length !== 2 || args[0] !== "--port")) ||
  rpc.protocol !== "http:" ||
  !["127.0.0.1", "localhost"].includes(rpc.hostname) ||
  !port ||
  port !== rpc.port
) {
  throw Error(
    "Start the local node on the loopback port configured in BLOCKCHAIN_RPC_URL.",
  );
}

const node = spawn(
  process.execPath,
  [
    "node_modules/hardhat/dist/src/cli.js",
    "node",
    "--network",
    "local",
    "--hostname",
    "127.0.0.1",
    "--port",
    port,
  ],
  { stdio: ["inherit", "pipe", "inherit"] },
);
node.once("exit", (code) => {
  process.exitCode = code ?? 1;
});
for (const signal of ["SIGINT", "SIGTERM"]) {
  process.once(signal, () => node.kill(signal));
}
let started = false;
for await (const line of createInterface({ input: node.stdout })) {
  if (!/private key:/i.test(line)) console.log(line);
  if (!started && line.includes("Started HTTP and WebSocket JSON-RPC server")) {
    started = true;
    try {
      await import("./ensure-deployment.mjs");
      console.log("VerityID registry ready.");
    } catch {
      // Keep the chain intact for diagnosis or a manual deployment retry.
      console.error(
        "Registry setup failed. Check the local signer and deployment, then run node scripts/ensure-deployment.mjs.",
      );
    }
  }
}
