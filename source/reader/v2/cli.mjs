// SPDX-License-Identifier: Apache-2.0
// Standalone offline examiner. Trust pin must be supplied independently.
import fs from 'node:fs';
import * as c from '../../packages/sdk/src/protocol-v1.mjs';
import {createVerifier2} from '../../packages/sdk/src/protocol-files-v2.mjs';
import {rootInput,authenticatedIssuer} from '../../packages/sdk/src/reader-trust-v1.mjs';
import {checkReceipt} from '../../packages/sdk/src/evidence-checker-v1.mjs';
globalThis.fetch=async()=>{throw Error('Offline examiner: network disabled.');};
const args=process.argv.slice(2),testOnly=args[0]==='--test-root';if(testOnly)args.shift();
try{
 if(args.length<2||args.length>3)throw Error('Usage: verify-receipt.mjs [--test-root] independently-reviewed-pin.json receipt.json [legacy-block-header.json]');
 const pin=c.parse(fs.readFileSync(args[0])),raw=fs.readFileSync(args[1]);c.check(raw.length<=2097152);
 const value=c.parse(raw),root=await rootInput(pin,{testOnly});let result;
 if(value.format==='timevolt-receipt-file/1')result=await checkReceipt(value,await authenticatedIssuer(value,root),{rootPublicKey:root,bitcoin:args[2]?JSON.parse(fs.readFileSync(args[2])):null});
 else result=await(await createVerifier2(pin,{testOnly}))(value);
 console.log(JSON.stringify({...result,offline:true,current_chain_checked:false,current_key_status_checked:false}));
 if(result.result!=='supported')process.exitCode=1;
}catch(error){console.log(JSON.stringify({result:'failed',offline:true,code:error.code||'offline_check_failed'}));process.exitCode=1;}
