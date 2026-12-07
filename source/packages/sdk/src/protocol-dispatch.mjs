// Reading compatibility is separate from strict receipt.v1 issuance validation.
import * as c from './protocol-v1.mjs';
import {RECEIPT_FORMATS,RECORD_TYPES,PROFILES,LINK_RELATIONS,REQUIRED_EXTENSIONS} from './protocol-registry.mjs';
export const NEWER_FORMAT_MESSAGE='This timevolt uses a newer format than this checker. Get the latest checker.';
const owns=(registry,key)=>typeof key==='string'&&Object.hasOwn(registry,key);
export function dispatchReceipt(value){
 c.check(value&&typeof value==='object'&&!Array.isArray(value));c.string(value.format,128,1);
 const unsupported=[],fileKnown=owns(RECEIPT_FORMATS,value.format);const newer=()=>({result:'newer-format',message:NEWER_FORMAT_MESSAGE,unsupported,body:null,file_known:fileKnown,envelope_known:false,protocol_known:false,suppresses_checks:false});
 if(!fileKnown)unsupported.push({kind:'format',value:value.format});
 // A newer container may carry a recognizable general JWS. Its known crypto
 // is checked without assuming that the container has the v1 file schema.
 if(!fileKnown&&!(typeof value.jws?.payload==='string'&&Array.isArray(value.jws?.signatures)&&typeof value.jws.signatures[0]?.protected==='string'))return newer();
 // Inspect the payload's dispatch labels before enforcing any type-specific
 // header/body rules. Unknown semantics must not become an invalid-v1 verdict.
 c.check(value.jws&&typeof value.jws.payload==='string');const body=c.parse(c.unb64(value.jws.payload));c.check(body&&typeof body==='object'&&!Array.isArray(body));c.string(body.protocol,128,1);
 if(body.protocol!=='timevolt/1'){unsupported.push({kind:'protocol',value:body.protocol});return {...newer(),envelope_known:true,body};}
 c.string(body.type,128,1);c.check(body.profile&&typeof body.profile==='object');c.string(body.profile.id,128,1);
 if(!owns(RECORD_TYPES,body.type)||RECORD_TYPES[body.type].schema!=='receipt.v1')unsupported.push({kind:'type',value:body.type});
 if(!owns(PROFILES,body.profile.id)||PROFILES[body.profile.id].schema!=='receipt.v1')unsupported.push({kind:'profile',value:body.profile.id});
 c.check(Array.isArray(body.links));
 for(const link of body.links){c.check(link&&typeof link==='object');c.string(link.rel,128,1);if(!owns(LINK_RELATIONS,link.rel))unsupported.push({kind:'rel',value:link.rel});}
 if(Object.hasOwn(body,'requires')){
  c.check(Array.isArray(body.requires));
  for(const label of body.requires){c.string(label,128,1);if(!owns(REQUIRED_EXTENSIONS,label))unsupported.push({kind:'required-extension',value:label});}
 }
 return {result:unsupported.length?'newer-format':'supported',...(unsupported.length?{message:NEWER_FORMAT_MESSAGE}:{}),unsupported,body,file_known:fileKnown,envelope_known:true,protocol_known:true,suppresses_checks:unsupported.some(x=>x.kind==='required-extension')};
}
