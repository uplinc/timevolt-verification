// SPDX-License-Identifier: Apache-2.0
// Candidate receipt-file/2 checks. No network or trust learned from a file/API.
import * as c from './protocol-v1.mjs';
import * as f from './protocol-files.mjs';
import {PROFILE_DIGEST} from './protocol-pins.mjs';
import {authorizeIssuer} from './protocol-authority.mjs';
import {rootInput,authenticatedIssuer} from './reader-trust-v1.mjs';
import {verifyTimestamp,verifyBitcoin,otsAttestations} from '../../../staging/src/verify.mjs';
import {TSA_PINS} from '../../../staging/src/trust.mjs';
import * as asn1 from '../../../staging/node_modules/asn1js/build/index.js';
import * as pki from '../../../staging/node_modules/pkijs/build/index.js';
import receiptSchema from '../../../contracts/timevolt-2/receipt-file.schema.json' with {type:'json'};
import packetSchema from '../../../contracts/timevolt-2/delivery.schema.json' with {type:'json'};
import profile from '../../../contracts/timevolt-2/profile.json' with {type:'json'};
import {schemaCheck} from './schema-v2.mjs';
export const FORMAT='timevolt-receipt-file/2',MAX_BYTES=2097152,PROFILE=profile.id;
const same=(a,b)=>c.jcs(a)===c.jcs(b);
const standard=raw=>{let s='';for(const x of raw)s+=String.fromCharCode(x);return btoa(s);};
export function validateBody2(body){const copy=structuredClone(body);copy.profile={id:c.PROFILE,digest:PROFILE_DIGEST};c.validateBody(copy);c.check(body.profile.id===PROFILE);return body;}
export function validatePacket(packet){return schemaCheck(packetSchema,packet);}
export async function validateReceipt2(value,{full=false}={}){
 schemaCheck(receiptSchema,value);
 c.check(c.match(c.patterns.record,value.id));const body=c.parse(c.unb64(value.jws.payload));validateBody2(body);
 c.check(value.id===await c.recordId(body)&&c.b64(await c.anchorMaterial(value.id,value.jws))===value.anchor_material);
 c.check(same(value.profile,profile)&&body.profile.digest===await c.digest(profile));
 for(const [name,ref]of [['policy',body.data.service_policy],['quote',body.data.fee_quote]])c.check(value[name].id===ref.id&&await c.digest(value[name])===ref.digest);
 c.shape(value.policy,['format','id','version','text']);c.check(value.policy.format==='timevolt-service-policy/1'&&value.policy.version==='2');
 c.shape(value.quote,['format','id','amount','unit','operation','service_policy']);c.check(value.quote.format==='timevolt-fee-quote/1'&&value.quote.amount==='0'&&value.quote.unit==='USD-cent'&&value.quote.operation===body.type&&same(value.quote.service_policy,body.data.service_policy));
 if(value.declaration){c.validateDeclaration(value.declaration);c.validateManifest(value.manifest);c.check(value.declaration.declarant===body.data.adoption.principal&&await c.declarationCommitment(value.declaration)===body.data.declaration_commitment&&await c.digest(value.manifest)===value.declaration.manifest_digest);}
 if(value.leaf_openings)await f.validateOpenings(value.leaf_openings,value.manifest,{full});
 if(full)c.check(value.declaration&&value.manifest&&value.leaf_openings,'full_receipt_required');
 return value;
}
export async function disclose2(input,{statement=false}={}){await validateReceipt2(input);const value=structuredClone(input);delete value.delivery;if(!statement)for(const name of ['declaration','manifest','leaf_openings'])delete value[name];return validateReceipt2(value);}
export function tsaComparison(tokens,items){
 if(tokens.length<2)return 'not-compared';const samples=[];
 for(const token of tokens){const accuracy=token.authority_accuracy,observation=items.find(x=>x.authority===token.provider)?.request_observation;
  if(!accuracy||!observation)return 'not-compared';
  const values=[accuracy.seconds??0,accuracy.millis??0,accuracy.micros??0];if(!values.every(x=>Number.isSafeInteger(x)&&x>=0))return 'not-compared';
  const margin=values[0]*1000+values[1]+values[2]/1000+Number(observation.uncertainty_us)/1000;
  const begin=c.timeValue(observation.started_at),end=c.timeValue(observation.finished_at),reported=c.timeValue(token.authority_time);
  c.check(begin<=end);samples.push({begin,end,reported,margin});
 }
 if(samples.some(x=>x.reported<x.begin-x.margin||x.reported>x.end+x.margin))return 'review-needed';
 const span=Math.max(...samples.map(x=>x.end))-Math.min(...samples.map(x=>x.begin));
 return Math.max(...samples.map(x=>x.reported))-Math.min(...samples.map(x=>x.reported))>span+samples.reduce((sum,x)=>sum+x.margin,0)?'review-needed':'compared';
}
async function checkDescendants(block){
 let previous=block.hash;
 for(const encoded of block.descendants||[]){const header=c.unb64(encoded,80),view=new DataView(header.buffer,header.byteOffset,header.byteLength),bits=view.getUint32(72,true),exponent=bits>>>24,mantissa=bits&0x7fffff;
  c.check(!(bits&0x800000)&&mantissa>0&&exponent>=3&&exponent<=33);
  const target=BigInt(mantissa)<<(8n*BigInt(exponent-3)),limit=0xffffn<<208n;
  c.check(target<=limit&&c.hex(header.slice(4,36).reverse())===previous);
  previous=c.hex((await c.h(await c.h(header))).reverse());c.check(BigInt('0x'+previous)<=target);
 }
 return {descendant_headers_checked:(block.descendants||[]).length,difficulty_context_checked:false};
}
export async function createVerifier2(rootConfig,{testOnly=false}={}){
 const root=await rootInput(rootConfig,{testOnly});
 return async function verify(value,{full=false}={}){
  const unknown=[],knownChecks=[];let body,issuer;
  try{
   c.check(value&&typeof value==='object'&&c.canonical(value).length<=MAX_BYTES);
   if(value.format!==FORMAT){unknown.push('file format');if(!Object.hasOwn(value,'jws'))return {result:'newer-format',headline:'newer-format',message:'This timevolt uses a newer format. Get the latest checker.',unsupported:unknown,checked:[],files_checked:false};}
   if(value.jws){body=c.parse(c.unb64(value.jws.payload));
    if(body.protocol!=='timevolt/1')unknown.push('protocol');
    if(body.type!=='com.timevolt.receipt.v1')unknown.push('type');
    if(body.profile?.id!==PROFILE)unknown.push('profile');
    if(body.requires?.length||body.links?.length)unknown.push('required extension or link');
    issuer=await authenticatedIssuer(value,root);await c.verifyEnvelope(value.jws,issuer);knownChecks.push('signature','key-authority-signatures');
    if(body.protocol==='timevolt/1'){c.check(value.id===await c.recordId(body)&&value.anchor_material===c.b64(await c.anchorMaterial(value.id,value.jws)));knownChecks.push('record-binding');}
   }
   c.check(body&&issuer);
   if(!unknown.length)await validateReceipt2(value,{full});
   const anchor=c.unb64(value.anchor_material,82),imprint=c.hex(await c.h(anchor)),tokens=[];
   for(const item of value.evidence?.tsa||[]){
    const checked=await verifyTimestamp({provider:item.authority,nonce_hex:BigInt(item.nonce).toString(16),response_der:standard(c.unb64(item.response))},imprint,anchor);
    c.check(checked.root_sha256===item.root_sha256&&checked.policy===item.policy_oid);
    const response=new pki.TimeStampResp({schema:asn1.fromBER(c.unb64(item.response)).result});
    c.check(c.b64(new Uint8Array(response.timeStampToken.toSchema().toBER(false)))===item.token);
    const cms=new pki.SignedData({schema:response.timeStampToken.content}),certHashes=new Set([TSA_PINS[item.authority].root_sha256]);
    for(const cert of cms.certificates||[])if(cert instanceof pki.Certificate)certHashes.add(c.hex(await c.h(new Uint8Array(cert.toSchema().toBER(false)))));
    for(const der of item.certificates){const raw=c.unb64(der);const parsed=asn1.fromBER(raw);c.check(parsed.offset===raw.length);new pki.Certificate({schema:parsed.result});c.check(certHashes.has(c.hex(await c.h(raw))));}
    tokens.push(checked);knownChecks.push('timestamp:'+item.authority);
   }
   let bitcoin=null;const evidence=value.evidence?.bitcoin;
   if(evidence){const paths=await otsAttestations(standard(c.unb64(evidence.ots)),imprint);
    c.check(paths.pending.every(x=>['https://alice.btc.calendar.opentimestamps.org','https://bob.btc.calendar.opentimestamps.org'].includes(x.uri.replace(/\/$/,''))));
    if(evidence.block)bitcoin=await verifyBitcoin(standard(c.unb64(evidence.ots)),imprint,{network:'mainnet',header:c.hex(c.unb64(evidence.block.header,80)),height:Number(evidence.block.height),block_hash:evidence.block.hash});
    else {c.check(paths.bitcoin.length===0,'block_header_missing');bitcoin={complete:false,pending_calendars:paths.pending};}
   }
   if(evidence?.block){const chain=await checkDescendants(evidence.block);Object.assign(bitcoin,chain);for(const x of evidence.block.observations||[])c.check(x.block_hash===evidence.block.hash);}
   let correctionSequence=0n;for(const correction of value.evidence?.corrections||[]){c.check(BigInt(correction.sequence)>correctionSequence);correctionSequence=BigInt(correction.sequence);}
   const comparison=tsaComparison(tokens,value.evidence?.tsa||[]);
   const times=tokens.map(x=>x.authority_time);if(bitcoin?.complete)times.push(bitcoin.bitcoin_block_time);
   const authority=body.protocol==='timevolt/1'?await authorizeIssuer(body,issuer,value.key_authority,root,times):null;
   if(authority)knownChecks.push('issuer-key-binding');if(evidence)knownChecks.push(bitcoin?.complete?'bitcoin-inclusion':'ots-binding');
   if(unknown.length)return {result:'newer-format',headline:'newer-format',message:'This timevolt uses a newer format. Get the latest checker.',unsupported:unknown,checks_suppressed:!!body.requires?.length,checked:body.requires?.length?[]:knownChecks,files_checked:false};
   // Source observations are unsigned saved claims, not independent proof of
   // today's active chain. Never promote a client headline just from those fields.
   return {result:'supported',headline:'checked',signature:true,authority,tsa_tokens:tokens,bitcoin,
           tsa_comparison:comparison,tsa_comparison_label:comparison==='not-compared'?"These dates can't be compared reliably.":comparison==='review-needed'?'The authority dates need review.':'The recorded intervals and stated accuracy were compared.',review_needed:comparison==='review-needed'||value.evidence?.status?.tsa_status==='review-needed',
           full:!!(value.declaration&&value.manifest&&value.leaf_openings),files_checked:false,
           current_chain_checked:false,current_key_status_checked:false,status_observations_authenticated:false};
  }catch(error){return {result:'failed',headline:'failed',message:'Known signature, format or evidence checks failed.',
      diagnostic_errors:[{component:'receipt-file-2',code:error.code||'known_check_failed'}],
      ...(unknown.length?{secondary_note:'This file also uses a newer format.'}:{}),files_checked:false};}
 };
}
