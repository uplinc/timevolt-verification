// SPDX-License-Identifier: Apache-2.0
// Shared /check/ and /c/ adapter. No on-load fetch or trust from attachments.
import * as c from '../../sdk/src/protocol-v1.mjs';
import * as f from '../../sdk/src/protocol-files.mjs';
import {createVerifier2} from '../../sdk/src/protocol-files-v2.mjs';
import {hashFile} from '../../sdk/src/browser-crypto.mjs';
import {extractPdf,inspectPdfEnvelope,displayFacts,MAX_PDF} from '../v1/checker.mjs';
import {sixConfirmations} from '../../sdk/src/status-observation.mjs';
import {observation2,CHECK_URL} from './model.mjs';
import * as pdfjs from '../node_modules/pdfjs-dist/build/pdf.mjs';
pdfjs.GlobalWorkerOptions.workerSrc='/app/certificate-assets/pdf.worker.mjs';
import {transactionFromProof} from '../model.mjs';
export {extractPdf,inspectPdfEnvelope,CHECK_URL};
const need=(ok,message)=>{if(!ok)throw Error(message);};
const standard=raw=>{let s='';for(const b of raw)s+=String.fromCharCode(b);return btoa(s);};
export async function createDocumentVerifier2(pin,{testOnly=false}={}){
 const verify=await createVerifier2(pin,{testOnly});return documentVerifier2(verify,{testOnly,rootFingerprint:pin.fingerprint});
}
// Explicit dependency port permits offline fake-provider acceptance tests. The
// public configured entry point above always constructs the real verifier.
export function documentVerifier2(verify,{testOnly=false,rootFingerprint}={}){
 async function inspect(receipt,{originals=[]}={}){
  const checked=await verify(receipt),matches=[];
  if(checked.result==='supported'&&receipt.leaf_openings?.length)for(const original of originals){
   const digest='sha256:'+c.hex(await hashFile(original));matches.push({name:original.name||'Original',indices:receipt.leaf_openings.filter(x=>x.opening.digest===digest&&x.opening.byte_length===String(original.size)).map(x=>x.index)});}
  const mismatch=matches.some(x=>!x.indices.length);
  return {...checked,...(mismatch?{result:'failed',headline:'failed'}:{}),matches,files_checked:matches.length>0&&!mismatch};
 }
 async function open(raw,options={}){
  need(raw instanceof Uint8Array&&raw.length<=MAX_PDF,'Input size limit.');
  if(raw[0]!==37)return inspect(raw[0]===137?await f.extractPNG(raw,{validate:false}):c.parse(raw),options);
  const pdf=await extractPdf(raw,{maxAttachments:64}),receipt=c.parse(pdf.files['receipt.json']),render=c.parse(pdf.files['certificate-render.json']);
  c.shape(render,['format','kind','reference','version','generated_at','test_only','paper','zone','observation','bitcoin','transaction','statement_printed','attachment_sha256']);
  need(render.format==='timevolt-certificate-render/2'&&render.test_only===testOnly&&['confirmation-slip','certificate'].includes(render.kind)&&['Letter','A4'].includes(render.paper),'Unsupported or mismatched document.');
  c.string(render.reference,64,1);c.timeValue(render.generated_at);need(c.match(c.patterns.decimal,render.version)&&typeof render.statement_printed==='boolean','Invalid presentation.');
  const checked=await inspect(receipt,options);if(checked.result!=='supported')return checked;
  const normalize=x=>String(x).replace(/\s/g,'');
  need(render.kind==='certificate'?/TIME RECEIPT CERTIFICATE/i.test(pdf.text):/CONFIRMATION SLIP/i.test(pdf.text),'Document title mismatch.');
  for(const [label,value]of displayFacts(receipt,checked,render.kind,render))need(normalize(pdf.text).includes(normalize(label+value)),'Printed fact differs from evidence: '+label);
  if(render.statement_printed)need(receipt.declaration&&normalize(pdf.text).includes(normalize(receipt.declaration.statement)),'Printed statement differs.');
  if(render.kind==='certificate'){
   need(!checked.review_needed&&sixConfirmations(render.observation,checked)&&c.jcs(render.observation)===c.jcs(observation2(receipt)),'Saved observations differ from the attached evidence.');
   need(c.jcs(render.bitcoin)===c.jcs(render.observation.bitcoin),'Block display differs.');
   const txs=await transactionFromProof(standard(c.unb64(receipt.evidence.bitcoin.ots)),c.hex(await c.h(c.unb64(receipt.anchor_material))),{...render.bitcoin,height:Number(render.bitcoin.height)},{multiple:true});
   need(render.transaction===txs.join(', '),'Transaction differs from the proof.');
   if(!checked.tsa_tokens.length)need(normalize(pdf.text).includes(normalize('Included in Bitcoin block '+render.bitcoin.height)),'Bitcoin-only headline differs from the proof.');
   if(pdf.text.includes('Existed no later than')){const time=checked.tsa_tokens.map(x=>x.authority_time).sort()[0];need(time,'Independent date missing.');const day=new Intl.DateTimeFormat('en-GB',{day:'numeric',month:'long',year:'numeric',timeZone:'UTC'}).format(new Date(time));need(normalize(pdf.text).includes(normalize('Existed no later than'+day)),'Headline date differs.');}
  }else need(checked.tsa_tokens.length>0&&!checked.review_needed,'Slip needs a checked date.');
  need(Object.keys(render.attachment_sha256).sort().join('|')===Object.keys(pdf.files).filter(x=>x!=='certificate-render.json').sort().join('|'),'Attachment inventory differs.');
  for(const [name,hash]of Object.entries(render.attachment_sha256))need(c.hex(await c.h(pdf.files[name]))===hash,'Attachment digest differs.');
  return {...checked,presentation_checked:true,pdf_bytes_issuer_signed:false,reference_authenticated:false,
   current_chain_checked:false,current_key_status_checked:false,confirmation_claim_independently_checked:false,
   render,pages:pdf.pages,message:'Signed evidence and displayed facts checked. Saved confirmations describe the stated observation time, not today’s chain.'};
 }
 return Object.freeze({inspect,open,testOnly,rootFingerprint});
}
