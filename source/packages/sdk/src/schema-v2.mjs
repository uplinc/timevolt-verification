// SPDX-License-Identifier: Apache-2.0
// Small evaluator for the bundled frozen schema vocabulary; no remote refs/code.
import * as c from './protocol-v1.mjs';
export function schemaCheck(schema,value){
 function valid(s,v,depth=0){
  c.check(depth<64);if(s===true)return;if(s===false)c.check(false);
  if(s.$ref){c.check(s.$ref.startsWith('#/$defs/'));return valid(schema.$defs[s.$ref.slice(8)],v,depth+1);}
  const matches=x=>{try{valid(x,v,depth+1);return true;}catch{return false;}};
  if(s.allOf)for(const x of s.allOf)valid(x,v,depth+1);
  if(s.anyOf)c.check(s.anyOf.some(matches));if(s.not)c.check(!matches(s.not));
  if(s.if){const next=matches(s.if)?s.then:s.else;if(next!==undefined)valid(next,v,depth+1);}
  if('const'in s)c.check(c.jcs(v)===c.jcs(s.const));if(s.enum)c.check(s.enum.some(x=>c.jcs(x)===c.jcs(v)));
  const object=v!==null&&typeof v==='object'&&!Array.isArray(v);
  if(s.type)c.check(s.type==='object'?object:s.type==='array'?Array.isArray(v):s.type==='null'?v===null:typeof v===s.type);
  if(object){for(const k of s.required||[])c.check(Object.hasOwn(v,k));for(const [k,x]of Object.entries(v)){if(s.propertyNames)valid(s.propertyNames,k,depth+1);if(s.properties?.[k])valid(s.properties[k],x,depth+1);else if(s.additionalProperties===false)c.check(false);else if(s.additionalProperties&&typeof s.additionalProperties==='object')valid(s.additionalProperties,x,depth+1);}}
  if(Array.isArray(v))for(let i=0;i<v.length;i++)valid(s.prefixItems?.[i]??s.items??true,v[i],depth+1);
  if(typeof v==='string'){
   c.string(v,[...v].length);if(s.pattern)c.check(new RegExp(s.pattern,'u').test(v));
   if(s['x-timevolt-calendar-valid'])c.timeValue(v);
   if(s['x-timevolt-nonblank'])c.check(c.nonblank(v));
   if(s['x-timevolt-canonical-base64url']){
    const raw=c.unb64(v);if(s['x-timevolt-decoded-bytes-exact'])c.check(raw.length===Number(s['x-timevolt-decoded-bytes-exact']));
    if(s['x-timevolt-decoded-bytes-max'])c.check(raw.length<=Number(s['x-timevolt-decoded-bytes-max']));
   }
   if(s['x-timevolt-unsigned-bits-max'])c.check(BigInt(v)<(1n<<BigInt(s['x-timevolt-unsigned-bits-max'])));
  }
  if(s['x-timevolt-jcs-bytes-max'])c.check(c.canonical(v).length<=Number(s['x-timevolt-jcs-bytes-max']));
 }
 c.canonical(value);valid(schema,value);
 if(schema['x-timevolt-raw-bytes-max'])c.check(c.canonical(value).length<=Number(schema['x-timevolt-raw-bytes-max']));
 for(const group of schema['x-timevolt-optional-together']||[])c.check(group.every(k=>Object.hasOwn(value,k))||group.every(k=>!Object.hasOwn(value,k)));
 return value;
}
