// Shared local verifier for /check/ and /c/. Trust never comes from a receipt.
import * as c from '../../sdk/src/protocol-v1.mjs';
import * as f from '../../sdk/src/protocol-files.mjs';
import {rootInput,authenticatedIssuer} from '../../sdk/src/reader-trust-v1.mjs';
import {checkReceipt} from '../../sdk/src/evidence-checker-v1.mjs';
import {hashFile} from '../../sdk/src/browser-crypto.mjs';
import {sixConfirmations} from '../../sdk/src/status-observation.mjs';
import * as pdfjs from '../node_modules/pdfjs-dist/build/pdf.mjs';
import pako from '../node_modules/pako/index.js';
export const CHECK_URL='https://timevolt.com/check/';
export const MAX_PDF=16*1024*1024,MAX_EXPANDED=12*1024*1024;
pdfjs.GlobalWorkerOptions.workerSrc='/certificate-assets/pdf.worker.mjs';
const need=(ok,message)=>{if(!ok)throw Error(message);};
export const sha=async raw=>c.hex(await c.h(raw));
export const displayLabel=value=>JSON.stringify(value).replace(/[^\x20-\x7e]/gu,char=>'\\u{'+char.codePointAt(0).toString(16)+'}');
export function inspectPdfEnvelope(raw){
 need(raw instanceof Uint8Array&&raw.length<=MAX_PDF,'PDF size limit');
 const text=new TextDecoder('latin1').decode(raw);need(text.startsWith('%PDF-'),'PDF required');
 // Our emitted PDF uses direct-length, non-object streams. Bound every inflated
 // stream before PDF.js touches it; imported general-purpose PDFs are not run.
 const active=/\/(?:Encrypt|ObjStm|XRef|OpenAction|AA|JavaScript|JS|Launch|XFA|RichMedia)\b/;
 const objects=new Set();let expanded=0,count=0,position=0;
 const start=/(?:^|[\r\n])(\d+) (\d+) obj\b/g;
 while((start.lastIndex=position,true)){
  const match=start.exec(text);if(!match)break;need(match[2]==='0'&&!objects.has(match[1]),'Unsupported generation or duplicate PDF object');objects.add(match[1]);need(objects.size<=5000,'PDF object limit');
  const begin=start.lastIndex,end=text.indexOf('endobj',begin);need(end>=0,'Truncated PDF object');
  const stream=/\r?\nstream\r?\n/g,prefix=text.slice(begin,end),sm=stream.exec(prefix);
  need(!active.test(sm?prefix.slice(0,sm.index):prefix),'Unsupported active or compressed PDF structure');
  if(sm){
   const dict=prefix.slice(0,sm.index),lengths=[...dict.matchAll(/\/Length\s+(\d+)(?!\d)/g)];
   need(lengths.length===1&&!/\/Length\s+\d+\s+\d+\s+R/.test(dict),'Direct PDF stream length required');
   const length=Number(lengths[0][1]),at=begin+stream.lastIndex;need(length<=MAX_PDF&&at+length<=raw.length,'PDF stream size limit');
   need(/^\r?\n?endstream\s+endobj/.test(text.slice(at+length,at+length+40)),'PDF stream boundary');
   const filters=[...dict.matchAll(/\/Filter\s+([^\r\n]+)/g)];let size=length;
   if(filters.length){need(filters.length===1&&filters[0][1].trim()==='/FlateDecode','Unsupported PDF filter');
    const inflate=new pako.Inflate();size=0;inflate.onData=chunk=>{size+=chunk.length;need(expanded+size<=MAX_EXPANDED,'PDF expansion limit');};
    inflate.push(raw.subarray(at,at+length),true);need(!inflate.err,'PDF compression error');
   }
   expanded+=size;need(expanded<=MAX_EXPANDED&&++count<=2000,'PDF expansion limit');position=at+length+9;
  }else{need(!/\bstream[\r\n]/.test(prefix),'Unsupported PDF stream delimiter');position=end+6;}
 }
 need(objects.size>0&&objects.size<=5000&&!active.test(text.slice(position)),'PDF object limit or active trailer');return {streams:count,expanded};
}
export async function extractPdf(raw,{maxAttachments=32}={}){
 inspectPdfEnvelope(raw);
 const loading=pdfjs.getDocument({data:raw.slice(),isEvalSupported:false,useSystemFonts:false,disableFontFace:true,maxImageSize:16000000,verbosity:0});
 const timeout=setTimeout(()=>loading.destroy(),15000);
 try{
  const document=await loading.promise;need(document.numPages>=1&&document.numPages<=96,'PDF page limit');
  const embedded=await document.getAttachments();need(embedded&&Object.keys(embedded).length<=maxAttachments,'Evidence attachment limit');
  const files={};let total=0;
  for(const [name,item]of Object.entries(embedded)){need(/^[a-zA-Z0-9_.-]{1,80}$/.test(name)&&name!=='__proto__','Unsafe attachment name');const bytes=new Uint8Array(item.content);total+=bytes.length;need(bytes.length<=4194304&&total<=8388608,'Evidence attachment size limit');files[name]=bytes;}
  need(files['receipt.json']&&files['certificate-render.json'],'Timevolt evidence attachments required');
  let text='';for(let n=1;n<=document.numPages;n++){const content=await(await document.getPage(n)).getTextContent();text+=content.items.map(x=>x.str).join(' ')+'\n';need(text.length<=1000000,'PDF text limit');}
  return {files,text,pages:document.numPages};
 }finally{clearTimeout(timeout);await loading.destroy();}
}
export function displayFacts(receipt,checked,kind,render){
 const body=c.parse(c.unb64(receipt.jws.payload)),observation=render.observation||{},times=checked.tsa_tokens||[];
 const facts=[['Record ID',receipt.id],['Receipt key pseudonym',body.data.adoption.principal],['Timevolt clock - issued',body.data.issued_at],['Timevolt clock - received',body.data.received_at],['Timevolt clock - adopted',body.data.adoption.adopted_at],['Declaration commitment',body.data.declaration_commitment],['Issuer key',c.envelopeParts(receipt.jws).header.kid]];
 for(const t of times)facts.push(['Dated by '+t.provider,t.authority_time]);
 if(kind==='certificate'){
  const btc=checked.bitcoin;need(btc?.complete,'Complete Bitcoin inclusion required');
  facts.push(['Bitcoin block',String(render.bitcoin.height)],['Block hash',btc.block_hash],['Bitcoin transaction',render.transaction],['Confirmations observed',String(Math.min(...(observation.chain_checks||[]).map(x=>Number(x.confirmations))))],['Observation checked at',observation.checked_at],['Miner-set block time',btc.bitcoin_block_time]);
 }
 for(const item of receipt.leaf_openings||[])facts.push(['File '+(Number(item.index)+1),item.opening.digest+' | '+item.opening.byte_length+' bytes | '+displayLabel(item.opening.label)]);
 return facts;
}
export async function createVerifier(config,{testOnly=false}={}){
 const root=await rootInput(config,{testOnly});
 async function inspect(receipt,{bitcoin=null,originals=[]}={}){
  if(bitcoin)bitcoin={...bitcoin,height:Number(bitcoin.height)};
  const dispatch=f.dispatchReceipt(receipt);let issuer;
  try{if(dispatch.envelope_known||dispatch.result!=='newer-format')issuer=await authenticatedIssuer(receipt,root);}catch{}
  const checked=await checkReceipt(receipt,issuer,{rootPublicKey:root,bitcoin});
  const matches=[],canCompare=(receipt.leaf_openings||[]).length>0;
  if(checked.result==='supported'&&canCompare)for(const original of originals){const digest='sha256:'+c.hex(await hashFile(original));matches.push({name:original.name||'Original',indices:(receipt.leaf_openings||[]).filter(x=>x.opening.digest===digest&&x.opening.byte_length===String(original.size)).map(x=>x.index)});}
  const mismatch=matches.some(x=>x.indices.length===0);
  return {...checked,...(mismatch?{result:'failed',headline:'failed',message:'A selected original has no matching disclosed file opening.'}:originals.length&&!canCompare?{message:'Saved time evidence checked. Open the full receipt file locally to compare original files.'}:{}),receipt,matches,files_checked:matches.length>0&&!mismatch,current_chain_checked:false};
 }
 async function open(raw,options={}){
  need(raw instanceof Uint8Array&&raw.length<=MAX_PDF,'Input size limit');
  if(raw[0]===37){
   const pdf=await extractPdf(raw),receipt=c.parse(pdf.files['receipt.json']),render=c.parse(pdf.files['certificate-render.json']);
   c.shape(render,['format','kind','reference','version','generated_at','test_only','paper','observation','bitcoin','transaction','statement_printed','attachment_sha256'],['zone']);need(render.format==='timevolt-certificate-render/1'&&['confirmation-slip','certificate'].includes(render.kind),'Unsupported presentation');
   c.string(render.reference,64,1);c.string(render.version,16,1);c.timeValue(render.generated_at);need(typeof render.statement_printed==='boolean'&&typeof render.test_only==='boolean'&&['Letter','A4'].includes(render.paper),'Presentation fields');
   need(render.test_only===testOnly,'Test presentation trust mismatch');
   const checked=await inspect(receipt,{...options,bitcoin:render.bitcoin});
   if(checked.result!=='supported')return checked;
   const expected=displayFacts(receipt,checked,render.kind,render),normalize=s=>s.replace(/\s/g,'');
   need(render.kind==='certificate'?/PRINTABLE CERTIFICATE|TIME RECEIPT CERTIFICATE/i.test(pdf.text):/CONFIRMATION SLIP/i.test(pdf.text),'Document title mismatch');
   for(const [label,value]of expected)need(normalize(pdf.text).includes(normalize(label+value)),'Printed fact differs from signed evidence: '+label);
   if(render.kind==='certificate'&&pdf.text.includes('Existed no later than')){
    const earliest=checked.tsa_tokens.map(x=>x.authority_time).sort((a,b)=>Date.parse(a)-Date.parse(b))[0];need(earliest,'An existence-by-date headline needs a verified independent timestamp');
    const day=new Intl.DateTimeFormat('en-GB',{day:'numeric',month:'long',year:'numeric',timeZone:'UTC'}).format(new Date(earliest));
    need(normalize(pdf.text).includes(normalize('Existed no later than'+day)),'Existence headline differs from the verified independent date');
   }
   if(render.statement_printed){need(receipt.declaration,'Statement not disclosed');need(normalize(pdf.text).includes(normalize(receipt.declaration.statement)),'Printed statement differs from adopted words');}
   if(render.kind==='certificate'){
    need(sixConfirmations(render.observation,checked),'Saved confirmation observation does not match the Bitcoin proof');
    const {transactionFromProof}=await import('../model.mjs');const transactions=await transactionFromProof(btoa(String.fromCharCode(...c.unb64(receipt.ots))),c.hex(await c.h(c.unb64(receipt.anchor_material))),{...render.bitcoin,height:Number(render.bitcoin.height)},{multiple:true});
    need(render.transaction===transactions.join(', '),'Transaction differs from OpenTimestamps proof');
   }
   const inventory=render.attachment_sha256;need(Object.keys(inventory).sort().join('|')===Object.keys(pdf.files).filter(x=>x!=='certificate-render.json').sort().join('|'),'Attachment inventory differs');
   for(const [name,hash]of Object.entries(inventory))need(await sha(pdf.files[name])===hash,'Attachment hash differs');
   return {...checked,presentation_checked:true,pdf_bytes_issuer_signed:false,saved_confirmation_observation:render.observation,current_chain_checked:false,confirmation_claim_independently_checked:false,reference_authenticated:false,render,pages:pdf.pages,message:'Signed evidence and displayed facts checked. Current chain status is a separate optional check.'+(checked.message?' '+checked.message:'')};
  }
  need(raw.length<=4194304,'Receipt file size limit');return inspect(raw[0]===137?await f.extractPNG(raw,{validate:false}):c.parse(raw),options);
 }
 return Object.freeze({inspect,open,testOnly,rootFingerprint:config.fingerprint});
}
