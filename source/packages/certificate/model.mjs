import * as asn1 from '../../staging/node_modules/asn1js/build/index.js';
import * as pki from '../../staging/node_modules/pkijs/build/index.js';
import {verifyReceipt,canonical,hash,hex,unhex,unb64,concat,TIME_SENTENCE} from '../../staging/src/verify.mjs';
import {TSA_PINS} from '../../staging/src/trust.mjs';
import {ripemd160,sha1} from '../../staging/node_modules/@noble/hashes/legacy.js';
import {keccak_256} from '../../staging/node_modules/@noble/hashes/sha3.js';
export {canonical};
export const sha256=async bytes=>hex(await hash(bytes));
export const bytes=value=>new TextEncoder().encode(typeof value==='string'?value:canonical(value));
export const grouped=value=>String(value).match(/.{1,8}/g)?.join(' ')||'';
export const stripOpening=receipt=>Object.fromEntries(Object.entries(receipt).filter(([key])=>!['record','application_manifest'].includes(key)));
export const pem=der=>'-----BEGIN CERTIFICATE-----\n'+btoa(String.fromCharCode(...unb64(der))).match(/.{1,64}/g).join('\n')+'\n-----END CERTIFICATE-----\n';
const need=(value,message)=>{if(!value)throw Error(message);};
const parse=data=>{const result=asn1.fromBER(data);need(result.offset===data.length,'Invalid ASN.1');return result.result;};
const raw=object=>new Uint8Array(object.valueBlock.valueHexView);
const integer=value=>hex(raw(value)).replace(/^0+(?=[0-9a-f])/,'');
const subjectNames={'2.5.4.3':'CN','2.5.4.6':'C','2.5.4.7':'L','2.5.4.8':'ST','2.5.4.10':'O','2.5.4.11':'OU','1.2.840.113549.1.9.1':'emailAddress'};
function authority(entry,validated){
 const response=new pki.TimeStampResp({schema:parse(unb64(entry.response_der))}),signed=new pki.SignedData({schema:response.timeStampToken.content}),info=new pki.TSTInfo({schema:parse(raw(signed.encapContentInfo.eContent))});
 const sid=signed.signerInfos[0].sid,signer=signed.certificates.find(cert=>cert.serialNumber?.isEqual(sid.serialNumber)&&cert.issuer.isEqual(sid.issuer));need(signer,'Signer certificate unavailable');
 const acc=info.accuracy?.toJSON();const accuracy=acc?[['seconds','s'],['millis','ms'],['micros','μs']].filter(([key])=>acc[key]!==undefined).map(([key,unit])=>`${acc[key]} ${unit}`).join(' + '):'not stated';
 return {...validated,endpoint:entry.provider==='freetsa'?'https://freetsa.org/tsr':'https://timestamp.sigstore.dev/api/v1/timestamp',serial:integer(info.serialNumber),nonce:entry.nonce_hex,policy:info.policy,accuracy:acc?'±'+accuracy:'not stated',signer:signer.subject.typesAndValues.map(x=>(subjectNames[x.type]||x.type)+'='+x.value.valueBlock.value).join(', ')};
}
function transaction(bytes){
 try{let p=0;const skip=n=>{need(p+n<=bytes.length,'Bounds');p+=n;},u32=()=>{need(p+4<=bytes.length,'Bounds');const n=new DataView(bytes.buffer,bytes.byteOffset+p,4).getUint32(0,true);p+=4;return n;},vint=()=>{need(p<bytes.length,'Bounds');const n=bytes[p++];if(n<253)return n;if(n===253){need(p+2<=bytes.length,'Bounds');const v=bytes[p]|bytes[p+1]<<8;p+=2;need(v>=253,'Noncanonical');return v;}throw Error('Excessive transaction');};
 const version=u32();need(version>=1&&version<=3,'Version');const ins=vint();need(ins>0&&ins<=10000,'Inputs');for(let i=0;i<ins;i++){skip(36);skip(vint());skip(4);}const outs=vint();need(outs>0&&outs<=10000,'Outputs');for(let i=0;i<outs;i++){skip(8);skip(vint());}skip(4);return p===bytes.length;
 }catch{return false;}
}
export async function transactionFromProof(ots,root,bitcoin,{multiple=false}={}){
 const data=unb64(ots);let pos=31,nodes=0;const take=n=>{need(pos+n<=data.length,'Truncated OTS');const b=data.slice(pos,pos+n);pos+=n;return b;},byte=()=>take(1)[0],uint=()=>{let n=0,m=1,b,k=0;do{b=byte();n+=(b&127)*m;m*=128;need(++k<=5,'Excessive OTS varint');}while(b&128);return n;},vector=()=>take(uint()),candidates=new Set();
 // magic (31 bytes), version, hash algorithm, digest; verified first by verifier.
 need(uint()===1&&byte()===8&&hex(take(32))===root,'OTS digest mismatch');
 const target=hex(unhex(bitcoin.header).slice(36,68));
 async function node(message,depth){need(depth<=256&&++nodes<20000,'OTS complexity');let reaches=false;
  async function branch(tag){
   if(tag===0){const kind=hex(take(8)),payload=vector();if(kind==='0588960d73d71901'){let n=0,m=1;for(const b of payload){n+=(b&127)*m;m*=128;if(!(b&128))break;}return n===bitcoin.height&&hex(message)===target;}return false;}
   let next;if(tag===8)next=await hash(message);else if(tag===2)next=sha1(message);else if(tag===3)next=ripemd160(message);else if(tag===0x67)next=keccak_256(message);else if(tag===0xf0||tag===0xf1){const arg=vector();next=tag===0xf0?concat(message,arg):concat(arg,message);}else if(tag===0xf2)next=message.slice().reverse();else if(tag===0xf3)next=bytes(hex(message));else throw Error('Unsupported OTS operation');
   const found=await node(next,depth+1);if(found&&tag===8&&transaction(message))candidates.add(hex((await hash(await hash(message))).reverse()));return found;
  }
  let tag=byte();while(tag===255){if(await branch(byte()))reaches=true;tag=byte();}return (await branch(tag))||reaches;
 }
 await node(unhex(root),0);need(multiple?candidates.size>=1:candidates.size===1,'The proof does not expose one unambiguous transaction ID');return multiple?[...candidates].sort():[...candidates][0];
}
export function validateLabel(label){need(typeof label==='string'&&Array.from(label).length<=120&&!/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/.test(label),'Use a label of at most 120 characters without control characters');return label;}
export async function certificateModel(receipt,reservation,{label='',zone=Intl.DateTimeFormat().resolvedOptions().timeZone}={}){
 validateLabel(label);need(reservation.environment==='staging'&&receipt.environment==='staging','Production signing is not enabled');need(receipt.record_id===reservation.record_id,'Certificate/receipt mismatch');
 const verification=await verifyReceipt(receipt,{expectedIssuer:reservation.issuer_public_key});need(verification.saved_status==='permanent'&&verification.opening_checked,'A verified Permanent opened receipt is required');
 need(receipt.batch.timestamps.length===2&&['freetsa','sigstore'].every(provider=>receipt.batch.timestamps.some(entry=>entry.provider===provider)),'Certificate v1 requires the two approved fallback authorities');
 const date=new Date(receipt.snapshot.body.checked_at);need(Number.isFinite(date.valueOf())&&date.valueOf()<=Date.now()+30000,'Invalid signed observation time');
 let fingerprint=receipt.record.subject.digest;
 if(receipt.application_manifest){need(receipt.application_manifest.files.length===1,'Print each file separately; a multi-file certificate is not yet qualified');fingerprint=receipt.application_manifest.files[0].sha256;}
 const authorities=['freetsa','sigstore'].map(provider=>authority(receipt.batch.timestamps.find(x=>x.provider===provider),verification.authorities.find(x=>x.provider===provider)));
 const earliest=authorities.reduce((a,b)=>Date.parse(a.authority_time)<=Date.parse(b.authority_time)?a:b).authority_time;
 new Intl.DateTimeFormat('en-US',{timeZone:zone}).format(new Date(earliest));
 return {receipt,reservation,label,zone,fingerprint,nonce:receipt.record.nonce,authorities,earliest,verification,transaction:await transactionFromProof(receipt.batch.ots,receipt.batch.root,receipt.batch.bitcoin),record_bytes:canonical(receipt.record),snapshot_hash:await sha256(bytes(receipt.snapshot.body)),evidence_digest:await sha256(bytes(stripOpening(receipt))),time_sentence:TIME_SENTENCE};
}
