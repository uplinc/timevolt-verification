// SPDX-License-Identifier: Apache-2.0
// Offline-first; every network check needs the named explicit button.
import * as c from '../../packages/sdk/src/protocol-v1.mjs';
import {createDocumentVerifier2} from '../../packages/certificate/v2/checker.mjs';
import {observation2} from '../../packages/certificate/v2/model.mjs';
import {liveChainCheck} from '../../staging/src/verify.mjs';
import * as pdfjs from '../../packages/certificate/node_modules/pdfjs-dist/build/pdf.mjs';
(async()=>{
 const $=id=>document.getElementById(id),config=globalThis.TV_PUBLIC_READER_BUILD;let verifier,receipt=null,checked=null,generation=0;
 try{verifier=await createDocumentVerifier2(config.pin,{testOnly:config.testOnly});
  const worker=Uint8Array.from(atob(globalThis.TV_PUBLIC_READER_WORKER),x=>x.charCodeAt(0));pdfjs.GlobalWorkerOptions.workerSrc=URL.createObjectURL(new Blob([worker],{type:'text/javascript'}));
 }catch{$('result').textContent='Verification is closed: the independently reviewed root fingerprint is missing. This is a preparation copy.';$('file').disabled=true;return;}
 $('root').textContent=config.pin.fingerprint;$('test').hidden=!config.testOnly;
 $('file').onchange=async()=>{
  const run=++generation;receipt=null;checked=null;$('live').disabled=true;$('original').disabled=true;$('chain').textContent='No live check requested.';
  try{const file=$('file').files[0];c.check(file&&file.size<=16*1024*1024);const bytes=new Uint8Array(await file.arrayBuffer());
   const result=await verifier.open(bytes);if(run!==generation)return;checked=result;
   if(bytes[0]===37){const {extractPdf}=await import('../../packages/certificate/v2/checker.mjs');receipt=c.parse((await extractPdf(bytes,{maxAttachments:64})).files['receipt.json']);}
   else if(bytes[0]===137){const f=await import('../../packages/sdk/src/protocol-files.mjs');receipt=await f.extractPNG(bytes,{validate:false});}else receipt=c.parse(bytes);
   $('result').textContent=result.result==='supported'?'Saved evidence checked.':result.headline==='newer-format'?'This file uses a newer format.': 'Failed: known evidence checks did not pass.';
   $('details').textContent=JSON.stringify(result,null,2);$('live').disabled=result.result!=='supported'||!result.bitcoin?.complete;$('original').disabled=result.result!=='supported';
  }catch{$('result').textContent='Failed: the file could not be checked.';}
 };
 $('original').onchange=async()=>{try{c.check(receipt&&checked?.result==='supported');const file=$('original').files[0];const result=await verifier.inspect(receipt,{originals:[file]});$('match').textContent=result.files_checked?'The exact original matches a disclosed file opening.':result.result==='failed'?'This original does not match a disclosed opening.':'This copy does not disclose file openings. Open the full receipt file.';}catch{$('match').textContent='The original could not be compared.';}};
 $('live').onclick=async()=>{const run=generation;try{c.check(receipt&&checked?.bitcoin?.complete);const block=observation2(receipt).bitcoin;const sources=await Promise.all(['mempool.space','blockstream.info'].map(source=>liveChainCheck({...block,height:Number(block.height)},source)));if(run!==generation)return;
   const permanent=sources.every(x=>x.in_best_chain&&x.confirmations>=6);$('chain').textContent=JSON.stringify({headline:permanent?'Permanent as of '+sources.map(x=>x.checked_at).sort()[0]:'Current confirmations checked; six-confirmation condition not met',sources},null,2);
  }catch{$('chain').textContent='The current chain could not be checked. Your saved evidence remains available.';}};
})();
