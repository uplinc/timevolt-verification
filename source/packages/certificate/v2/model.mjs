// SPDX-License-Identifier: Apache-2.0
// Local presentation only. No PDF signature, server snapshot or private upload.
import * as c from '../../sdk/src/protocol-v1.mjs';
import {disclose2} from '../../sdk/src/protocol-files-v2.mjs';
import {sixConfirmations} from '../../sdk/src/status-observation.mjs';
import {transactionFromProof} from '../model.mjs';
import {displayFacts} from '../v1/checker.mjs';
export const CHECK_URL='https://timevolt.com/check/';
const need=(ok,message)=>{if(!ok)throw Error(message);};
const standard=raw=>{let s='';for(const b of raw)s+=String.fromCharCode(b);return btoa(s);};
export function observation2(receipt){
 const state=receipt.evidence?.status,block=receipt.evidence?.bitcoin?.block;
 if(!block||!state)return {};
 return {checked_at:state.checked_at,bitcoin_status:state.bitcoin_status,
  bitcoin:{height:block.height,block_hash:block.hash,header:c.hex(c.unb64(block.header,80))},
  chain_checks:(block.observations||[]).map(x=>({source:x.source,checked_at:x.checked_at,block_height:block.height,
   tip_height:x.tip_height,confirmations:String(Number(x.tip_height)-Number(block.height)+1),in_best_chain:x.active,
   active_hash_at_height:x.active?x.block_hash:'',block_hash:x.block_hash}))};
}
export async function model2(verifier,original,reservation,{kind='confirmation-slip',paper='Letter',full=false,
 statement=false,generatedAt=new Date().toISOString(),zone='UTC'}={}){
 need(['confirmation-slip','certificate'].includes(kind)&&['Letter','A4'].includes(paper),'Choose a document and paper size.');
 const checked=await verifier.inspect(original);
 need(checked.result==='supported'&&checked.signature&&checked.authority?.valid&&!checked.review_needed,'Verified evidence without a review warning is required.');
 const receipt=await disclose2(original,{statement:full}),observation=observation2(original);
 if(kind==='confirmation-slip')need(checked.tsa_tokens.length>0,'A checked independent date is required for a confirmation slip.');
 else {need(sixConfirmations(observation,checked),'A complete Bitcoin proof and two saved six-confirmation observations are required.');
  need(/^cg2_[a-f0-9]{64}$/.test(reservation.grant_id),'Choose the free certificate before its waiting result is closed.');}
 need(!statement||full&&receipt.declaration,'Choose the full version before printing your words.');
 const transactions=kind==='certificate'?await transactionFromProof(standard(c.unb64(original.evidence.bitcoin.ots)),c.hex(await c.h(c.unb64(original.anchor_material))),{...observation.bitcoin,height:Number(observation.bitcoin.height)},{multiple:true}):[];
 const render={format:'timevolt-certificate-render/2',kind,reference:kind==='certificate'?reservation.grant_id:reservation.code,
  version:reservation.version||'1',generated_at:generatedAt,test_only:verifier.testOnly,paper,zone,
  observation,bitcoin:kind==='certificate'?observation.bitcoin:null,transaction:kind==='certificate'?transactions.join(', '):null,
  statement_printed:statement,attachment_sha256:{}};
 // The locked number block is short; the full random grant remains in the
 // manifest. A display reference is neither an authentication nor lookup key.
 if(kind==='certificate')render.reference='TV-C-'+reservation.grant_id.slice(4,20).toUpperCase();
 else need(/^[0-9A-V]{12}$/.test(render.reference),'A device-only confirmation code is required.');
 c.timeValue(generatedAt);c.check(c.match(c.patterns.decimal,render.version));
 const facts=displayFacts(receipt,checked,kind,render);
 if(kind==='certificate')facts.push(['Saved observation trust','Saved service observations; not issuer-signed. Current chain not checked.']);
 const evidenceAttachments={};
 if(receipt.evidence?.bitcoin)evidenceAttachments['batch.ots']=c.unb64(receipt.evidence.bitcoin.ots);
 for(const [i,item]of(receipt.evidence?.tsa||[]).entries()){
  evidenceAttachments['timestamp-'+i+'.tst']=c.unb64(item.token);
  evidenceAttachments['response-'+i+'.tsr']=c.unb64(item.response);
  for(const [j,der]of item.certificates.entries())evidenceAttachments['chain-'+i+'-'+j+'.der']=c.unb64(der);
 }
 return {receipt,checked,render,facts,evidenceAttachments,creator:'Timevolt receipt-file/2 local renderer',
  statement:statement?receipt.declaration.statement:null,url:CHECK_URL,
  provesText:!checked.tsa_tokens.length?'The signed timevolt was included in the Bitcoin block shown. Its miner-set block time is not an exact UTC creation time. Disclosed originals can be compared on your device.':null,
  bitcoinOnlyHeadline:'Included in Bitcoin block '+(observation.bitcoin?.height||''),
  slipReferenceText:'This is a confirmation slip, not a certificate. The code is your private reference and retrieves nothing. Open your saved receipt file to check or collect its waiting updates.',
  disclosureNotice:full?'Full version: your statement and disclosed file details are in the attached receipt.':'Private version: statement and file details omitted. Keep your full receipt separately.'};
}
export async function versionEntry2(receipt,render,pdf,previous=null){
 const entry={format:'timevolt-local-document-version/2',receipt_id:receipt.id,kind:render.kind,version:render.version,
  generated_at:render.generated_at,paper:render.paper,statement_printed:render.statement_printed,full_disclosure:!!receipt.declaration,
  receipt_sha256:c.hex(await c.h(c.canonical(receipt))),pdf_sha256:c.hex(await c.h(pdf)),pdf:c.b64(pdf),previous_digest:previous?.digest||''};
 return {...entry,digest:c.hex(await c.h(c.canonical(entry)))};
}
