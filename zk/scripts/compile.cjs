// WASI expects POSIX paths. The npm CLI uses Windows backslashes on Windows.
const {CircomRunner,bindings}=require('circom2');
const fs=require('node:fs'),path=require('node:path');
const args=process.argv.slice(2).map(v=>v.startsWith('-')?v:path.relative(process.cwd(),path.resolve(v)).replaceAll('\\','/'));
new CircomRunner({args,env:process.env,preopens:{'.':'.'},bindings:{...bindings,fs,exit:code=>process.exit(code)}})
.execute(fs.readFileSync(require.resolve('circom2/circom.wasm')))
.catch(()=>{console.error('Circom compilation failed');process.exit(1)});

