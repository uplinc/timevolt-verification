import * as c from './protocol-v1.mjs';
import {p256} from '@noble/curves/nist.js';
import {validateAuthority,authorizeReceipt,authorizeIssuer} from './protocol-authority.mjs';
import {dispatchReceipt} from './protocol-dispatch.mjs';
export {dispatchReceipt,NEWER_FORMAT_MESSAGE} from './protocol-dispatch.mjs';
const same=(a,b)=>c.hex(a)===c.hex(b);
export function boundedBinary(value,max,length){c.check(typeof value==='string'&&value.length<=Math.ceil(max*4/3));const raw=c.unb64(value,length);c.check(raw.length<=max,'invalid_request',422);return raw;}
export function boundedDocument(v){c.check(v&&typeof v==='object'&&!Array.isArray(v)&&c.canonical(v).length<=65536);return v;}
export function keyBounds(v){c.check(v&&typeof v==='object'&&!Array.isArray(v)&&Object.keys(v).length<=16);for(const [name,item]of Object.entries(v)){c.string(name,64,1);if(typeof item==='string')c.string(item,256);}return v;}
export function authoritySize(v){c.check(c.canonical(v).length<=4096);return v;}
export function authorityEnvelopeBounds(v){authoritySize(v);c.envelopeParts(v,{cty:c.AUTHORITY_CTY});return v;}
export async function authorityElement(v){authorityEnvelopeBounds(v);await validateAuthority(c.envelopeParts(v,{cty:c.AUTHORITY_CTY}).body);return v;}
export function validateKey(v){
 c.canonical(v);c.shape(v,['format','private_jwk','capability','salt_seed','api']);c.check(v.format==='timevolt-receipt-key/1'&&v.api==='https://api.timevolt.com'&&c.match(c.patterns.hex,v.salt_seed));c.string(v.api,128);c.string(v.capability,256,1);c.unb64(v.capability,32);
 keyBounds(v.private_jwk);const j=c.shape(v.private_jwk,['kty','crv','x','y','d'],['ext','key_ops']);c.check(Object.keys(j).length<=16&&j.kty==='EC'&&j.crv==='P-256');for(const [key,x]of Object.entries(j)){c.string(key,64,1);if(typeof x==='string')c.string(x,256);}
 if('ext'in j)c.check(typeof j.ext==='boolean');if('key_ops'in j)c.check(c.jcs(j.key_ops)==='["deriveBits"]');
 let pub;try{pub=p256.getPublicKey(c.unb64(j.d,32),false);}catch{throw new c.ProtocolError();}
 c.check(same(pub.slice(1,33),c.unb64(j.x,32))&&same(pub.slice(33),c.unb64(j.y,32)));return v;
}
export async function validateOpenings(v,manifest,{full=false}={}){
 c.check(Array.isArray(v));let previous=-1;
 for(const item of v){c.shape(item,['index','opening']);c.check(c.match(c.patterns.decimal,item.index));const index=Number(item.index);c.check(previous<index&&index<manifest.leaves.length);c.check(await c.leafDigest(item.opening)===manifest.leaves[index]);previous=index;}
 if(full)c.check(v.length===manifest.leaves.length);
}
export async function validateReceipt(v){
 c.canonical(v);c.shape(v,['format','id','jws','anchor_material','key_authority'],['tsa_tokens','tsa_certificates','ots','profile','policy','quote','declaration','manifest','leaf_openings','status_checked_at']);
 c.check(v.format==='timevolt-receipt-file/1'&&c.match(c.patterns.record,v.id));
 // Parse strict JWS shape without making a trust claim; verifyReceipt below needs an explicit trust pin.
 const body=c.parse(c.unb64(v.jws.payload));c.validateBody(body);c.check(v.id===await c.recordId(body));c.check(same(c.unb64(v.anchor_material,82),await c.anchorMaterial(v.id,v.jws)));
 c.check(Array.isArray(v.key_authority)&&v.key_authority.length>=1&&v.key_authority.length<=16);
 for(const a of v.key_authority)await authorityElement(a);
 if(v.tsa_tokens!==undefined){c.check(Array.isArray(v.tsa_tokens)&&v.tsa_tokens.length<=4);for(const t of v.tsa_tokens){c.shape(t,['authority','token']);c.string(t.authority,128,1);boundedBinary(t.token,16384);}}
 if(v.tsa_certificates!==undefined){c.check(Array.isArray(v.tsa_certificates)&&v.tsa_certificates.length<=16);for(const x of v.tsa_certificates)boundedBinary(x,16384);}
 if(v.ots!==undefined)boundedBinary(v.ots,65536);
 c.check([0,3].includes(['profile','policy','quote'].filter(k=>k in v).length));
 for(const [key,ref]of [['profile',body.profile],['policy',body.data.service_policy],['quote',body.data.fee_quote]])if(key in v){boundedDocument(v[key]);c.check(v[key].id===ref.id&&await c.digest(v[key])===ref.digest);}
 if(v.policy!==undefined){c.shape(v.policy,['format','id','version','text']);c.check(v.policy.format==='timevolt-service-policy/1'&&typeof v.policy.version==='string'&&typeof v.policy.text==='string');c.shape(v.quote,['format','id','amount','unit','operation','service_policy']);c.check(v.quote.format==='timevolt-fee-quote/1'&&v.quote.amount==='0'&&v.quote.unit==='USD-cent'&&v.quote.operation===body.type&&c.jcs(v.quote.service_policy)===c.jcs(body.data.service_policy));}
 c.check(('declaration'in v)===('manifest'in v));
 if(v.declaration!==undefined){c.validateDeclaration(v.declaration);c.validateManifest(v.manifest);c.check(v.declaration.declarant===body.data.adoption.principal&&await c.declarationCommitment(v.declaration)===body.data.declaration_commitment&&await c.digest(v.manifest)===v.declaration.manifest_digest);}
 if(v.leaf_openings!==undefined){c.check('manifest'in v);await validateOpenings(v.leaf_openings,v.manifest);}
 if(v.status_checked_at!==undefined)c.timeValue(v.status_checked_at);return v;
}
export async function verifyReceipt(v,publicKey,{rootPublicKey=null,proofTimes=[]}={}){
 const dispatch=dispatchReceipt(v);
 if(dispatch.result==='newer-format'){
  const checked=[],diagnostic_errors=[];let evidence_checkable=false;
  const attempt=async(component,fn)=>{try{await fn();checked.push(component);return true;}catch(e){diagnostic_errors.push({component,code:e.code||'known_part_failed'});return false;}};
  if(dispatch.file_known)await attempt('receipt-file-structure',()=>{c.shape(v,['format','id','jws','anchor_material','key_authority'],['tsa_tokens','tsa_certificates','ots','profile','policy','quote','declaration','manifest','leaf_openings','status_checked_at']);c.check(Array.isArray(v.key_authority)&&v.key_authority.length>=1&&v.key_authority.length<=16);});
  if(dispatch.envelope_known){
   await attempt('signature',()=>c.verifyEnvelope(v.jws,publicKey));
   if(rootPublicKey&&v.key_authority)await attempt('key-authority-signatures',async()=>{c.check(Array.isArray(v.key_authority)&&v.key_authority.length>=1&&v.key_authority.length<=16);const {verifyAuthority}=await import('./protocol-authority.mjs');await Promise.all(v.key_authority.map(a=>verifyAuthority(a,rootPublicKey)));});
   if(dispatch.protocol_known)evidence_checkable=await attempt('record-binding',async()=>{c.check(v.id===await c.recordId(dispatch.body));c.check(same(c.unb64(v.anchor_material,82),await c.anchorMaterial(v.id,v.jws)));});
   if(rootPublicKey&&dispatch.protocol_known)await attempt('issuer-key-binding',()=>authorizeIssuer(dispatch.body,publicKey,v.key_authority,rootPublicKey,proofTimes));
   if(dispatch.unsupported.every(x=>x.kind==='format'))await attempt('record-schema',()=>c.validateBody(dispatch.body));
  }
  const failed=diagnostic_errors.length>0;
  return {result:failed?'failed':'newer-format',headline:failed?'failed':'newer-format',message:failed?'Failed: known evidence checks did not pass.':dispatch.message,...(failed?{secondary_note:'This file also uses a newer format.'}:{}),unsupported:dispatch.unsupported,checked:dispatch.suppresses_checks?[]:checked,diagnostic_errors,evidence_checkable,checks_suppressed:dispatch.suppresses_checks,files_checked:false,semantics_checked:false};
 }
 await validateReceipt(v);const body=await c.verifyJWS(v.jws,publicKey),authority=rootPublicKey?await authorizeReceipt(body,publicKey,v.key_authority,rootPublicKey,proofTimes):null;return {result:'supported',headline:'checked',signature:true,authority,trust:authority?.valid?'explicit caller root pin':authority?'issuer authority signature checked; independent proof required':'explicit caller issuer pin; root authority not verified',files_checked:false};
}
export async function checkReceipt(v,publicKey,options={}){
 try{return await verifyReceipt(v,publicKey,options);}catch(e){
  let dispatch;try{dispatch=dispatchReceipt(v);}catch{}
  const unsupported=dispatch?.unsupported||[];
  return {result:'failed',headline:'failed',message:'Failed: known format or evidence checks did not pass.',...(unsupported.length?{secondary_note:'This file also uses a newer format.'}:{}),unsupported,checked:[],diagnostic_errors:[{component:'known-format-or-evidence',code:e.code||'known_check_failed'}],files_checked:false,semantics_checked:false};
 }
}
export async function validateBackup(v){c.canonical(v);c.shape(v,['format','id','declaration','manifest','leaf_openings']);c.check(v.format==='timevolt-backup/1'&&c.match(c.patterns.record,v.id));c.validateDeclaration(v.declaration);c.validateManifest(v.manifest);c.check(await c.digest(v.manifest)===v.declaration.manifest_digest);await validateOpenings(v.leaf_openings,v.manifest,{full:true});return v;}
export async function disclose(receipt,indices=null,{statement=true}={}){
 await validateReceipt(receipt);const v={...receipt};
 if(!statement)for(const key of ['declaration','manifest','leaf_openings','profile','policy','quote'])delete v[key];
 else if(indices!==null){c.check(indices.length===new Set(indices).size&&indices.every(Number.isInteger));const map=new Map((v.leaf_openings||[]).map(x=>[Number(x.index),x]));c.check(indices.every(i=>map.has(i)));const selected=indices.toSorted((a,b)=>a-b).map(i=>map.get(i));if(selected.length)v.leaf_openings=selected;else delete v.leaf_openings;}
 return validateReceipt(v);
}
export function project(tsa_status='none',bitcoin_status='waiting'){
 c.check(['none','dated'].includes(tsa_status)&&['waiting','in-progress','confirmation-policy-met','delayed','failed','reorg-recheck'].includes(bitcoin_status));
 return {status:bitcoin_status==='confirmation-policy-met'?'permanent':tsa_status==='dated'?'dated':bitcoin_status==='in-progress'?'bitcoin-in-progress':'pending',tsa_status,bitcoin_status};
}
const PNG=c.unhex('89504e470d0a1a0a'),enc=new TextEncoder(),keyword=enc.encode('timevolt-receipt-file'),prefix=c.concat(keyword,new Uint8Array(5));
function crc32(raw){let n=0xffffffff;for(const b of raw){n^=b;for(let i=0;i<8;i++)n=(n>>>1)^((n&1)?0xedb88320:0);}return (n^0xffffffff)>>>0;}
function u32(n){const raw=new Uint8Array(4);new DataView(raw.buffer).setUint32(0,n);return raw;}
function chunk(kind,raw){const type=enc.encode(kind);return c.concat(u32(raw.length),type,raw,u32(crc32(c.concat(type,raw))));}
function chunks(raw){
 c.check(same(raw.slice(0,8),PNG));let offset=8;const out=[];
 while(offset<raw.length){c.check(offset+12<=raw.length);const view=new DataView(raw.buffer,raw.byteOffset+offset),size=view.getUint32(0),end=offset+size+12;c.check(end<=raw.length);const type=raw.slice(offset+4,offset+8),payload=raw.slice(offset+8,end-4);c.check(crc32(c.concat(type,payload))===view.getUint32(size+8));out.push({kind:String.fromCharCode(...type),payload});offset=end;}
 c.check(out.length&&out[0].kind==='IHDR'&&out.at(-1).kind==='IEND'&&!out.at(-1).payload.length&&out.filter(x=>x.kind==='IHDR').length===1&&out.filter(x=>x.kind==='IEND').length===1);return out;
}
function isReceipt(x){return x.kind==='iTXt'&&same(x.payload.slice(0,keyword.length+1),c.concat(keyword,Uint8Array.of(0)));}
export async function embedPNG(raw,receipt,{validate=validateReceipt}={}){await validate(receipt);const parts=chunks(raw);c.check(!parts.some(isReceipt));return c.concat(PNG,...parts.slice(0,-1).map(x=>chunk(x.kind,x.payload)),chunk('iTXt',c.concat(prefix,c.canonical(receipt))),chunk('IEND',new Uint8Array()));}
export async function extractPNG(raw,{validate=true}={}){const found=chunks(raw).filter(isReceipt);c.check(found.length===1&&same(found[0].payload.slice(0,prefix.length),prefix));const bytes=found[0].payload.slice(prefix.length),v=c.parse(bytes);c.check(same(bytes,c.canonical(v)));return validate?validateReceipt(v):v;}
