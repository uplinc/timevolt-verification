// Local-only timevolt/1 export verification. No fetch or production trust pin.
import * as asn1 from 'asn1js';
import * as pki from 'pkijs';
import * as c from '../../packages/sdk/src/protocol-v1.mjs';
import * as f from '../../packages/sdk/src/protocol-files.mjs';
import {authorizeReceipt,authorizeIssuer} from '../../packages/sdk/src/protocol-authority.mjs';
import {verifyTimestamp,verifyBitcoin,otsAttestations} from './verify.mjs';
const standard=raw=>{let s='';for(const b of raw)s+=String.fromCharCode(b);return btoa(s);};
export async function verifyTimevolt(receipt,publicKey,{bitcoin=null,rootPublicKey=null}={}){
 let dispatch;try{dispatch=f.dispatchReceipt(receipt);}catch{return {...await f.checkReceipt(receipt,publicKey,{rootPublicKey}),tsa_tokens:[],bitcoin:null,time_flags:[]};}
 const initial=await f.checkReceipt(receipt,publicKey,{rootPublicKey:dispatch.result==='newer-format'?rootPublicKey:null});
 if(dispatch.result==='newer-format'){
  const result={...initial,tsa_tokens:[],bitcoin:null};
  if(initial.evidence_checkable){
   try{const evidence=await verifyEvidence(receipt,bitcoin);if(rootPublicKey){const times=evidence.tokens.map(x=>x.authority_time);if(evidence.btc?.complete)times.push(evidence.btc.bitcoin_block_time);await authorizeIssuer(dispatch.body,publicKey,receipt.key_authority,rootPublicKey,times);}if(!initial.checks_suppressed){result.tsa_tokens=evidence.tokens;result.bitcoin=evidence.btc;result.checked=[...initial.checked,...evidence.tokens.map(x=>'timestamp:'+x.provider),...(evidence.btc?.complete?['bitcoin-inclusion']:[])];}}
   catch(e){result.diagnostic_errors=[...initial.diagnostic_errors,{component:'time-evidence',code:e.code||'known_time_evidence_failed'}];result.result=result.headline='failed';result.message='Failed: known time evidence did not pass.';result.secondary_note='This file also uses a newer format.';}
  }
  return result;
 }
 if(initial.result==='failed')return {...initial,tsa_tokens:[],bitcoin:null,time_flags:[]};
 try{
 const {tokens,btc}=await verifyEvidence(receipt,bitcoin);
 const body=c.parse(c.unb64(receipt.jws.payload)),issued=Date.parse(body.data.issued_at),flags=tokens.filter(x=>Date.parse(x.authority_time)<issued-300000||Date.parse(x.authority_time)>issued+900000).map(x=>({authority:x.provider,reason:'independent-time-outside-issuance-window'}));
 const times=tokens.map(x=>x.authority_time);if(btc?.complete)times.push(btc.bitcoin_block_time);
 const authority=rootPublicKey?await authorizeReceipt(body,publicKey,receipt.key_authority,rootPublicKey,times):null;
 return {result:'supported',headline:'checked',signature:true,authority,trust:authority?.valid?'explicit caller root pin':authority?'issuer authority signature checked; independent proof required':'explicit staging issuer pin; root authority not verified',tsa_tokens:tokens,bitcoin:btc,time_flags:flags};
 }catch(e){return {result:'failed',headline:'failed',message:'Failed: known time evidence or issuer authority did not pass.',checked:[],diagnostic_errors:[{component:'time-evidence-or-authority',code:e.code||'known_check_failed'}],files_checked:false,semantics_checked:false,tsa_tokens:[],bitcoin:null,time_flags:[]};}
}
async function verifyEvidence(receipt,bitcoin){
 const anchor=c.unb64(receipt.anchor_material,82),root=c.hex(await c.h(anchor)),tokens=[];
 for(const item of receipt.tsa_tokens||[]){
  const raw=c.unb64(item.token),parsed=asn1.fromBER(raw);c.check(parsed.offset===raw.length);
  const content=new pki.ContentInfo({schema:parsed.result});c.check(content.contentType==='1.2.840.113549.1.7.2');
  const signed=new pki.SignedData({schema:content.content}),infoBytes=new Uint8Array(signed.encapContentInfo.eContent.getValue()),infoASN=asn1.fromBER(infoBytes);c.check(infoASN.offset===infoBytes.length);
  const info=new pki.TSTInfo({schema:infoASN.result});c.check(info.nonce);const nonce=c.hex(new Uint8Array(info.nonce.valueBlock.valueHexView)).replace(/^0+(?=[0-9a-f])/,'');
  const wrapper=new asn1.Sequence({value:[new asn1.Sequence({value:[new asn1.Integer({value:0})]}),parsed.result]});
  tokens.push(await verifyTimestamp({provider:item.authority,nonce_hex:nonce,response_der:standard(new Uint8Array(wrapper.toBER(false)))},root,anchor));
 }
 let btc=null;if(receipt.ots){const ots=standard(c.unb64(receipt.ots)),paths=await otsAttestations(ots,root);btc=bitcoin?await verifyBitcoin(ots,root,bitcoin):paths.bitcoin.length?{complete:false,needs_block_header:true,claimed_heights:paths.bitcoin.map(x=>x.height)}:await verifyBitcoin(ots,root,null);}
 return {tokens,btc};
}
