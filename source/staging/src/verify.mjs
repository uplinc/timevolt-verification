// SPDX-License-Identifier: Apache-2.0
// Offline evidence verification. No fetch calls except the explicit liveChainCheck.
import * as asn1 from 'asn1js';
import * as pki from 'pkijs';
import {TSA_PINS} from './trust.mjs';
import receiptSchema from '../../contracts/v1/receipt.schema.json' with {type:'json'};
import receiptSchemaV2 from '../../contracts/v2/receipt.schema.json' with {type:'json'};
import {ripemd160,sha1} from '@noble/hashes/legacy.js';
import {keccak_256} from '@noble/hashes/sha3.js';
export const TIME_SENTENCE='Bitcoin inclusion proves that this commitment was included in the identified block; the block timestamp is miner-provided and does not establish an exact UTC creation time.';
export const check=(ok,message)=>{if(!ok)throw Error(message);};
export const hex=a=>Array.from(new Uint8Array(a),b=>b.toString(16).padStart(2,'0')).join('');
export const unhex=(s,n)=>{check(typeof s==='string'&&/^(?:[a-f0-9]{2})+$/.test(s)&&(!n||s.length===n*2),'Invalid hex');return Uint8Array.from(s.match(/../g),x=>parseInt(x,16));};
export const unb64=s=>{check(typeof s==='string'&&s.length<=2**21&&/^[A-Za-z0-9+/]*={0,2}$/.test(s),'Invalid base64');const decoded=atob(s);check(btoa(decoded)===s,'Noncanonical base64');return Uint8Array.from(decoded,c=>c.charCodeAt(0));};
export const concat=(...arrays)=>{const r=new Uint8Array(arrays.reduce((s,a)=>s+a.length,0));let i=0;for(const a of arrays){r.set(a,i);i+=a.length;}return r;};
export const hash=async(a,algorithm='SHA-256')=>new Uint8Array(await crypto.subtle.digest(algorithm,a));
const eq=(a,b)=>hex(a)===hex(b);
const raw=n=>new Uint8Array(n.valueBlock.valueHexView);
const integerHex=n=>{check(n instanceof asn1.Integer,'ASN.1 integer required');const v=raw(n);check(v.length&&!(v[0]&128),'Negative integer');return hex(v).replace(/^0+(?=[0-9a-f])/,'');};
const parse=a=>{check(a.length<=1048576,'ASN.1 size limit');const r=asn1.fromBER(a);check(r.offset===a.length&&r.offset>0,'Malformed or trailing ASN.1');return r.result;};
const children=n=>{check(n?.valueBlock?.value instanceof Array,'ASN.1 sequence expected');return n.valueBlock.value;};
export const canonical=x=>{if(typeof x==='string'){for(let i=0;i<x.length;i++){const n=x.charCodeAt(i);if(n>=0xd800&&n<=0xdbff){const next=x.charCodeAt(++i);check(next>=0xdc00&&next<=0xdfff,'Unpaired surrogate');}else check(!(n>=0xdc00&&n<=0xdfff),'Unpaired surrogate');}return JSON.stringify(x);}if(x===null||typeof x==='boolean')return JSON.stringify(x);if(typeof x==='number'){check(Number.isSafeInteger(x),'Unsafe integer');return String(x);}if(Array.isArray(x))return '['+x.map(canonical).join(',')+']';check(x&&typeof x==='object','Invalid canonical value');return '{'+Object.keys(x).sort().map(k=>canonical(k)+':'+canonical(x[k])).join(',')+'}';};

// The frozen profile uses this small, explicit JSON Schema vocabulary only.
export function validateReceiptShape(value,{fixture=false}={}){
 function valid(s,v,path,depth=0){
  check(depth<32,'Receipt nesting limit');
  if(s.anyOf){check(s.anyOf.some(option=>{try{valid(option,v,path,depth+1);return true;}catch{return false;}}),'Schema union mismatch: '+path);return;}
  if('const'in s)check(v===s.const||(fixture&&path==='$.batch.bitcoin.network'&&v==='fixture-regtest'),'Schema constant: '+path);
  if(s.enum)check(s.enum.includes(v),'Schema enum: '+path);
  if(!s.type)return;
  const type=s.type;check(type==='null'?v===null:type==='array'?Array.isArray(v):type==='object'?v!==null&&typeof v==='object'&&!Array.isArray(v):type==='integer'?Number.isSafeInteger(v):typeof v===type,'Schema type: '+path);
  if(type==='object'){
   for(const k of s.required||[])check(Object.hasOwn(v,k),'Required field: '+path+'.'+k);
   for(const k of Object.keys(v)){check(s.properties?.[k]||s.additionalProperties!==false,'Unknown field: '+path+'.'+k);if(s.properties?.[k])valid(s.properties[k],v[k],path+'.'+k,depth+1);}
  }else if(type==='array'){
   check(v.length>=(s.minItems||0)&&v.length<=(s.maxItems??Infinity),'Array length: '+path);
   if(s.uniqueItems)check(new Set(v.map(canonical)).size===v.length,'Duplicate array item: '+path);
   v.forEach((item,i)=>valid(s.items,item,path+'['+i+']',depth+1));
  }else if(type==='string'){
   check(v.length<=(s.maxLength??Infinity)&&(!s.pattern||new RegExp(s.pattern).test(v)),'Schema string: '+path);
   if(s.format==='date-time')check(/^\d{4}-\d{2}-\d{2}T/.test(v)&&Number.isFinite(Date.parse(v)),'Invalid observation time: '+path);
  }else if(type==='integer')check(v>=(s.minimum??-Infinity)&&v<=(s.maximum??Infinity),'Integer range: '+path);
 }
 check(value?.version===1||value?.version===2,'Unsupported receipt version');valid(value.version===2?receiptSchemaV2:receiptSchema,value,'$');return true;
}

export async function membership(recordId,path){
 check(path?.algorithm==='timevolt-batch-v1'&&Number.isSafeInteger(path.total)&&path.total>=2&&path.total<=1000000&&Number.isSafeInteger(path.index)&&path.index>=0&&path.index<path.total-1&&Array.isArray(path.siblings)&&path.siblings.length<=20,'Invalid batch membership');
 let current=await hash(concat(Uint8Array.of(0),unhex(recordId,32))),index=path.index,width=path.total,used=0,preimage;
 while(width>1){const sibling=unhex(path.siblings[used++],32);if(!(index%2)&&index+1===width)check(eq(sibling,current),'Invalid odd-leaf duplication');preimage=concat(Uint8Array.of(1),...(index%2?[sibling,current]:[current,sibling]));current=await hash(preimage);index=Math.floor(index/2);width=Math.ceil(width/2);}
 check(used===path.siblings.length,'Wrong Merkle path length');return {root:hex(current),preimage};
}

export async function verifyTimestamp(entry,root,preimage,{pins=TSA_PINS}={}){
 check(entry&&pins[entry.provider],'Unknown timestamp provider');const pin=pins[entry.provider];
 const response=new pki.TimeStampResp({schema:parse(unb64(entry.response_der))});
 check(response.status.status===0||response.status.status===1,'Timestamp status not granted');
 check(!response.status.failInfo,'Timestamp failure flags');check(response.timeStampToken?.contentType==='1.2.840.113549.1.7.2','Missing signed timestamp');
 const signed=new pki.SignedData({schema:response.timeStampToken.content});
 check(signed.signerInfos.length===1&&signed.certificates?.length<=8,'Timestamp signer/certificate count');
 check(signed.encapContentInfo.eContentType==='1.2.840.113549.1.9.16.1.4'&&signed.encapContentInfo.eContent,'Wrong timestamp content type');
 const infoSchema=parse(new Uint8Array(signed.encapContentInfo.eContent.getValue())),info=new pki.TSTInfo({schema:infoSchema});
 const rawTime=new TextDecoder().decode(raw(children(infoSchema)[4])),timeMatch=rawTime.match(/^(\d{14})(?:\.(\d{1,9}))?Z$/);
 check(timeMatch,'Unsupported timestamp time precision');
 const seconds=Date.UTC(+rawTime.slice(0,4),+rawTime.slice(4,6)-1,+rawTime.slice(6,8),+rawTime.slice(8,10),+rawTime.slice(10,12),+rawTime.slice(12,14));
 const exactNanoseconds=BigInt(seconds)*1000000n+BigInt((timeMatch[2]||'').padEnd(9,'0'));
 check(info.version===1&&info.messageImprint.hashAlgorithm.algorithmId==='2.16.840.1.101.3.4.2.1','Timestamp must imprint SHA-256');
 check(hex(raw(info.messageImprint.hashedMessage))===root,'Wrong timestamp imprint');
 check(typeof entry.nonce_hex==='string'&&/^[a-f0-9]{1,64}$/.test(entry.nonce_hex)&&info.nonce&&integerHex(info.nonce)===entry.nonce_hex.replace(/^0+(?=[0-9a-f])/ ,''),'Wrong timestamp nonce');
 check(pin.policies.includes(info.policy),'Unaccepted timestamp policy');
 check(hex(await hash(preimage))===root,'Batch root preimage mismatch');
 const rootDER=unb64(pin.root_der);check(hex(await hash(rootDER))===pin.root_sha256,'Trust-root pin mismatch');
 const anchor=new pki.Certificate({schema:parse(rootDER)});
 const suppliedCertificates=[...signed.certificates];
 // Authorities embed cross-signed copies of the trust anchor. Use the pinned
 // self-signed copy instead of exploring its unrelated cross-signing branch.
 const anchorSPKI=anchor.subjectPublicKeyInfo.toSchema().toBER(false);
 signed.certificates=signed.certificates.filter(c=>!(c instanceof pki.Certificate&&c.subject.isEqual(anchor.subject)&&eq(c.subjectPublicKeyInfo.toSchema().toBER(false),anchorSPKI)));
 const attrs=signed.signerInfos[0].signedAttrs?.attributes;check(Array.isArray(attrs)&&new Set(attrs.map(a=>a.type)).size===attrs.length,'Missing/duplicate signed attributes');
 const contentType=attrs.find(a=>a.type==='1.2.840.113549.1.9.3');check(contentType?.values.length===1&&contentType.values[0].valueBlock.toString()==='1.2.840.113549.1.9.16.1.4','Signed content type mismatch');
 check(['2.16.840.1.101.3.4.2.1','2.16.840.1.101.3.4.2.2','2.16.840.1.101.3.4.2.3'].includes(signed.signerInfos[0].digestAlgorithm.algorithmId),'Weak/unsupported CMS digest');
 const result=await signed.verify({signer:0,data:preimage,checkChain:true,trustedCerts:[anchor],checkDate:info.genTime,extendedMode:true,passedWhenNotRevValues:true});
 check(result.signatureVerified===true&&result.signerCertificateVerified===true,'Timestamp CMS/chain invalid');
 if(pin.chain_sha256){const actual=[];for(const cert of result.certificatePath||[])actual.push(hex(await hash(cert.toSchema().toBER(false))));check(canonical(actual)===canonical(pin.chain_sha256),'Pinned timestamp chain differs');}
 if(pin.valid_for){const start=BigInt(Date.parse(pin.valid_for.start))*1000000n,end=pin.valid_for.end?BigInt(Date.parse(pin.valid_for.end))*1000000n:null;check(exactNanoseconds>=start&&(end===null||exactNanoseconds<=end),'Authority time outside pinned authorization window');}
 for(const cert of result.certificatePath||[])check(BigInt(cert.notBefore.value.valueOf())*1000000n<=exactNanoseconds&&exactNanoseconds<=BigInt(cert.notAfter.value.valueOf())*1000000n,'Certificate is expired or not yet valid at exact authority time');
 const signer=result.signerCertificate;check(signer,'No signer certificate');
 const eku=signer.extensions?.find(e=>e.extnID==='2.5.29.37');
 check(eku?.critical&&eku.parsedValue?.keyPurposes.length===1&&eku.parsedValue.keyPurposes[0]==='1.3.6.1.5.5.7.3.8','Exclusive critical timestamping EKU required');
 let essCount=0;
 for(const oid of ['1.2.840.113549.1.9.16.2.12','1.2.840.113549.1.9.16.2.47']){
  const attribute=attrs.find(a=>a.type===oid);if(!attribute)continue;essCount++;check(attribute.values.length===1,'ESS value count');
  const certIDs=children(children(attribute.values[0])[0]);check(certIDs.length>=1&&certIDs.length<=8,'ESS certificate count');
  for(let i=0;i<certIDs.length;i++){
   const fields=children(certIDs[i]);let algorithm=oid.endsWith('.12')?'SHA-1':'SHA-256',offset=0;
   if(oid.endsWith('.47')&&fields[0] instanceof asn1.Sequence){algorithm={'2.16.840.1.101.3.4.2.1':'SHA-256','2.16.840.1.101.3.4.2.2':'SHA-384','2.16.840.1.101.3.4.2.3':'SHA-512'}[children(fields[0])[0].valueBlock.toString()];check(algorithm,'Unsupported ESS digest');offset=1;}
   check(fields[offset] instanceof asn1.OctetString,'Invalid ESS certificate hash');
   const candidates=i===0?[signer]:[...suppliedCertificates,anchor].filter(c=>c instanceof pki.Certificate);let matched=null;
   for(const c of candidates)if(eq(await hash(c.toSchema().toBER(false),algorithm),raw(fields[offset])))matched=c;
   check(matched,'ESS signing-certificate hash mismatch');
   if(fields[offset+1]){const issuerSerial=children(fields[offset+1]);check(issuerSerial.length===2&&matched.serialNumber.isEqual(issuerSerial[1]),'ESS serial mismatch');const names=new pki.GeneralNames({schema:issuerSerial[0]});check(names.names.some(n=>n.type===4&&n.value.isEqual(matched.issuer)),'ESS issuer mismatch');}
   check(fields.length===offset+1||fields.length===offset+2,'Invalid ESS fields');
  }
 }
 check(essCount>0,'ESS signing-certificate attribute missing');
 return {provider:entry.provider,authority_time:info.genTime.toISOString(),authority_time_asn1:rawTime,authority_accuracy:info.accuracy?.toJSON()||null,policy:info.policy,root_sha256:pin.root_sha256,signer_certificate_sha256:hex(await hash(signer.toSchema().toBER(false))),validated:true,revocation_checked:false,certificate_validation_time:info.genTime.toISOString()};
}

class Cursor {
 constructor(bytes){this.bytes=bytes;this.pos=0;}
 read(n){check(Number.isSafeInteger(n)&&n>=0&&this.pos+n<=this.bytes.length,'Truncated OTS proof');const r=this.bytes.slice(this.pos,this.pos+n);this.pos+=n;return r;}
 byte(){return this.read(1)[0];}
 uint(max=0x7fffffff){let value=0,scale=1,count=0,b;do{b=this.byte();check(++count<=5,'Excessive OTS integer');value+=(b&127)*scale;scale*=128;}while(b&128);check(value<=max&&!(count>1&&b===0),'Noncanonical/excessive OTS integer');return value;}
 vector(max){return this.read(this.uint(max));}
 eof(){check(this.pos===this.bytes.length,'Trailing OTS bytes');}
}
export async function otsAttestations(ots,root){
 const bytes=unb64(ots);check(bytes.length<=1048576,'OTS size limit');const c=new Cursor(bytes),magic=unhex('004f70656e54696d657374616d7073000050726f6f6600bf89e2e884e89294');
 check(eq(c.read(magic.length),magic)&&c.uint()===1&&c.byte()===8,'Unsupported detached OTS format');check(hex(c.read(32))===root,'OTS file digest is not the batch root');
 const bitcoin=[],pending=[];let nodes=0;
 async function node(message,depth){
  check(depth<=256&&++nodes<=20000&&message.length<=4096,'OTS complexity limit');
  async function branch(tag){
   if(tag===0){const kind=hex(c.read(8)),payload=new Cursor(c.vector(8192));
    if(kind==='0588960d73d71901'){const height=payload.uint();payload.eof();check(message.length===32,'Invalid Bitcoin attestation length');bitcoin.push({height,merkle_root:hex(message)});}
    else if(kind==='83dfe30d2ef90c8e'){const uri=new TextDecoder('utf-8',{fatal:true}).decode(payload.vector(1000));payload.eof();pending.push({commitment:hex(message),uri});}
    return;
   }
   let next;
   if(tag===8)next=await hash(message);
   else if(tag===2)next=sha1(message);
   else if(tag===3)next=ripemd160(message);
   else if(tag===0x67)next=keccak_256(message);
   else if(tag===0xf0||tag===0xf1){const argument=c.vector(4096);check(argument.length>0,'Empty OTS argument');next=tag===0xf0?concat(message,argument):concat(argument,message);}
   else if(tag===0xf2){check(message.length>0,'Empty OTS reverse');next=message.slice().reverse();}
   else if(tag===0xf3){check(message.length>0,'Empty OTS hexlify');next=new TextEncoder().encode(hex(message));}
   else throw Error('Unsupported OTS operation '+tag);
   await node(next,depth+1);
  }
  let tag=c.byte();while(tag===255){await branch(c.byte());tag=c.byte();}await branch(tag);
 }
 await node(unhex(root,32),0);c.eof();return {bitcoin,pending};
}

export async function verifyBitcoin(ots,root,bitcoin,{network='mainnet'}={}){
 const paths=await otsAttestations(ots,root);
 if(!bitcoin){check(paths.bitcoin.length===0,'Complete OTS proof is missing its block header');return {complete:false,pending_calendars:paths.pending};}
 check(bitcoin.network===network,'Bitcoin network/profile mismatch');
 const header=unhex(bitcoin.header,80),view=new DataView(header.buffer),bits=view.getUint32(72,true),exponent=bits>>>24,mantissa=bits&0x7fffff;
 check(network==='mainnet'||network==='fixture-regtest','Unsupported Bitcoin network');
 check(! (bits&0x800000)&&mantissa>0&&exponent>=3&&exponent<=33,'Invalid proof-of-work target');
 const target=BigInt(mantissa)<<(8n*BigInt(exponent-3)),limit=network==='mainnet'?(0xffffn<<208n):(0x7fffffn<<232n);
 check(target<=limit,'Target exceeds network limit');
 const blockHash=hex((await hash(await hash(header))).reverse());check(BigInt('0x'+blockHash)<=target,'Invalid block-header proof of work');
 check(bitcoin.block_hash===blockHash&&Number.isSafeInteger(bitcoin.height)&&bitcoin.height>=0,'Header/hash/height mismatch');
 check(paths.bitcoin.some(a=>a.height===bitcoin.height&&a.merkle_root===hex(header.slice(36,68))),'OTS attestation does not reach the block header');
 return {complete:true,block_hash:blockHash,claimed_height:bitcoin.height,bitcoin_block_time:new Date(view.getUint32(68,true)*1000).toISOString(),network};
}

export const CHAIN_SOURCES=Object.freeze({'mempool.space':'https://mempool.space/api','blockstream.info':'https://blockstream.info/api'});
export async function liveChainCheck(bitcoin,source,{fetcher=globalThis.fetch,now=()=>new Date().toISOString(),ownSourceURL=null}={}){
 check(Object.hasOwn(CHAIN_SOURCES,source)||source==='own-node','Choose a named chain source first');let base=CHAIN_SOURCES[source];
 if(source==='own-node'){
  const u=new URL(ownSourceURL);check(!u.username&&!u.password&&!u.search&&!u.hash&&(u.protocol==='https:'||(u.protocol==='http:'&&['127.0.0.1','localhost','[::1]'].includes(u.hostname))),'Use a credential-free HTTPS or loopback read-only Esplora API');base=u.href.replace(/\/$/,'');
 }
 check(/^[a-f0-9]{64}$/.test(bitcoin.block_hash)&&Number.isSafeInteger(bitcoin.height)&&bitcoin.height>=0,'Invalid block lookup');
 async function get(path,json=false){const r=await fetcher(base+path,{cache:'no-store',credentials:'omit',redirect:'error',referrerPolicy:'no-referrer',signal:AbortSignal.timeout(15000)});check(r.ok,'Chain source unavailable');const text=await r.text();check(text.length<=100000,'Chain response size limit');return json?JSON.parse(text):text.trim();}
 const tipHash=await get('/blocks/tip/hash');check(/^[a-f0-9]{64}$/.test(tipHash),'Invalid tip hash');
 const tip=await get('/block/'+tipHash,true),activeHash=await get('/block-height/'+bitcoin.height),status=await get('/block/'+bitcoin.block_hash+'/status',true),header=await get('/block/'+bitcoin.block_hash+'/header'),endTip=await get('/blocks/tip/hash');
 check(tip.id===tipHash&&Number.isSafeInteger(tip.height)&&tip.height>=bitcoin.height,'Invalid chain tip');
 check(header===bitcoin.header,'Explorer header differs from saved evidence');check(endTip===tipHash,'Chain tip changed during observation; retry');
 const active=activeHash===bitcoin.block_hash&&status.in_best_chain===true&&status.height===bitcoin.height;
 return {source,source_url:base,checked_at:now(),block_hash:bitcoin.block_hash,block_height:bitcoin.height,active_hash_at_height:activeHash,in_best_chain:active,tip_hash:tipHash,tip_height:tip.height,confirmations:active?tip.height-bitcoin.height+1:0};
}

const CORRECTION_DOMAIN=new TextEncoder().encode('TIMEVOLT/status-correction/v1\0');
const SNAPSHOT_DOMAIN=new TextEncoder().encode('TIMEVOLT/evidence-snapshot/v1\0');
export async function signedBody(signed,issuer,domain){
 check(signed&&signed.body&&signed.issuer_key_id===hex(await hash(unhex(issuer,32))),'Issuer key mismatch');
 const key=await crypto.subtle.importKey('raw',unhex(issuer,32),{name:'Ed25519'},false,['verify']);
 check(await crypto.subtle.verify('Ed25519',key,unb64(signed.signature),concat(domain,new TextEncoder().encode(canonical(signed.body)))),'Evidence signature mismatch');return signed.body;
}
export async function verifyReceipt(receipt,{expectedIssuer=null,pins=TSA_PINS,fixture=false}={}){
 validateReceiptShape(receipt,{fixture});
 check(receipt?.format==='timevolt.receipt'&&[1,2].includes(receipt.version)&&['staging','production'].includes(receipt.environment),'Unsupported receipt version/environment');
 check(Object.keys(receipt).every(k=>['format','version','environment','record_id','record','application_manifest','membership','batch','issuer_public_key','snapshot','corrections'].includes(k)),'Unknown v1 field');
 const path=await membership(receipt.record_id,receipt.membership),batch=receipt.batch;check(batch&&batch.root===path.root,'Batch membership mismatch');
 let openingChecked=false;
 if(receipt.record){const r=receipt.record;check(Object.keys(r).sort().join(',')==='nonce,profile,references,subject'&&r.profile==='timevolt.record.v1'&&r.subject?.algorithm==='sha256','Invalid opened core record');unhex(r.subject.digest,32);unhex(r.nonce,32);check(Array.isArray(r.references)&&r.references.length<=256&&r.references.every((x,i)=>/^[a-f0-9]{64}$/.test(x)&&(!i||x>r.references[i-1])),'Invalid core references');check(Object.keys(r.subject).sort().join(',')==='algorithm,digest','Invalid subject');check(hex(await hash(concat(new TextEncoder().encode('TIMEVOLT/record/v1\0'),new TextEncoder().encode(canonical(r)))))===receipt.record_id,'Opening does not match commitment');openingChecked=true;}
 if(receipt.application_manifest){
  const m=receipt.application_manifest;check(openingChecked&&Object.keys(m).sort().join(',')==='files,profile'&&m.profile==='timevolt.recipe.release.alpha1'&&Array.isArray(m.files)&&m.files.length>=1&&m.files.length<=20,'Invalid release manifest');
  for(const f of m.files){check(Object.keys(f).sort().join(',')==='bytes,name,sha256'&&typeof f.name==='string'&&Number.isSafeInteger(f.bytes)&&f.bytes>=0,'Invalid file manifest');unhex(f.sha256,32);}
  check(hex(await hash(new TextEncoder().encode(canonical(m))))===receipt.record.subject.digest,'Release manifest binding mismatch');
 }
 check(Object.keys(batch).sort().join(',')==='bitcoin,calendar_submissions,ots,root,timestamps','Unknown batch fields');
 check(Array.isArray(batch.timestamps)&&batch.timestamps.length<=4&&new Set(batch.timestamps.map(t=>t.provider)).size===batch.timestamps.length,'Timestamp provider list');
 const authorities=[];for(const token of batch.timestamps)authorities.push(await verifyTimestamp(token,batch.root,path.preimage,{pins}));
 check(Array.isArray(batch.calendar_submissions)&&batch.calendar_submissions.length<=8&&new Set(batch.calendar_submissions.map(c=>c.url)).size===batch.calendar_submissions.length,'Calendar submission list');
 const bitcoin=batch.ots?await verifyBitcoin(batch.ots,batch.root,batch.bitcoin,{network:fixture?batch.bitcoin?.network||'mainnet':'mainnet'}):{complete:false};
 const issuer=receipt.issuer_public_key;unhex(issuer,32);if(expectedIssuer)check(expectedIssuer===issuer,'Untrusted service issuer');
 const snapshot=await signedBody(receipt.snapshot,issuer,SNAPSHOT_DOMAIN);check(snapshot.profile==='timevolt.evidence-snapshot.v1'&&snapshot.record_id===receipt.record_id&&snapshot.batch_sha256===hex(await hash(new TextEncoder().encode(canonical(batch)))),'Snapshot binding mismatch');
 check(['pending','dated','permanent'].includes(snapshot.status),'Unknown status');check(Array.isArray(receipt.corrections)&&receipt.corrections.length<=10000,'Correction list');
 let previous='0'.repeat(64);const corrections=[];
 for(const entry of receipt.corrections){const body=await signedBody(entry,issuer,CORRECTION_DOMAIN);check(body.profile==='timevolt.status-correction.v1'&&body.record_id===receipt.record_id&&body.sequence===corrections.length+1&&body.previous_sha256===previous,'Correction chain mismatch');previous=hex(await hash(new TextEncoder().encode(canonical(entry))));corrections.push(body);}
 check(snapshot.correction_head===previous,'Missing/stale correction log');
 if(snapshot.status!=='pending')check(authorities.length>0,'Dated status has no validated timestamp');
 if(snapshot.status==='permanent')check(bitcoin.complete&&batch.calendar_submissions.length>=2&&snapshot.chain_checks?.length===2&&new Set(snapshot.chain_checks.map(c=>c.source)).size===2&&snapshot.chain_checks.every(c=>Object.hasOwn(CHAIN_SOURCES,c.source)&&c.source_url===CHAIN_SOURCES[c.source]&&c.in_best_chain===true&&c.confirmations>=6&&Number.isSafeInteger(c.tip_height)&&c.confirmations===c.tip_height-c.block_height+1&&c.block_hash===bitcoin.block_hash&&c.active_hash_at_height===bitcoin.block_hash&&c.block_height===bitcoin.claimed_height&&Number.isFinite(Date.parse(c.checked_at))),'Permanent lacks six-confirmation cross-checks');
 return {saved_evidence_valid:true,opening_checked:openingChecked,dated:authorities.length>0,authorities,bitcoin,saved_status:snapshot.status,saved_status_as_of:snapshot.checked_at,service_issuer_pinned:Boolean(expectedIssuer),chain_checked_live:false,corrections,detail:'Saved evidence checks out. Current main-chain membership, confirmations and later corrections have not been checked.',bitcoin_time_sentence:TIME_SENTENCE};
}
