/* timevolt/1 revision 5 implementation. No API or JOSE dependency. */
import {ed25519Fallback,sha256Bytes,hmac256} from './browser-crypto.mjs';
import {STATEMENT_CATEGORIES,RECORD_TYPES,PROFILES} from './protocol-registry.mjs';
const enc=new TextEncoder(),dec=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true});
export class ProtocolError extends Error{constructor(code='invalid_request',status=422){super('The request does not match the protocol.');this.code=code;this.status=status;}}
export function check(ok,code='invalid_request',status=422){if(!ok)throw new ProtocolError(code,status);}
export const hex=bytes=>Array.from(new Uint8Array(bytes),n=>n.toString(16).padStart(2,'0')).join('');
export function unhex(s){check(typeof s==='string'&&match(/^(?:[0-9a-f]{2})*$/,s));return Uint8Array.from(s.match(/../g)||[],c=>parseInt(c,16));}
export function concat(...parts){const out=new Uint8Array(parts.reduce((n,p)=>n+p.length,0));let i=0;for(const p of parts){out.set(p,i);i+=p.length;}return out;}
export const nonblank=s=>!/^[\p{White_Space}]*$/u.test(s);
export function string(s,max=128,min=0){check(typeof s==='string'&&[...s].length>=min&&[...s].length<=max);for(let i=0;i<s.length;i++){const n=s.charCodeAt(i);if(n>=0xd800&&n<=0xdbff){const next=s.charCodeAt(++i);check(next>=0xdc00&&next<=0xdfff);}else check(n<0xdc00||n>0xdfff);}return s;}
export function jcs(v,depth=0){
 check(depth<64,'invalid_request',422);
 if(v===null||typeof v==='boolean')return JSON.stringify(v);
 if(typeof v==='string'){string(v,[...v].length);return JSON.stringify(v);}
 check(v&&typeof v==='object'&&(Array.isArray(v)||Object.getPrototypeOf(v)===null||Object.getPrototypeOf(v)===Object.prototype));
 const fields=Object.getOwnPropertyDescriptors(v),keys=Reflect.ownKeys(fields);
 check(keys.every(k=>typeof k==='string'&&Object.hasOwn(fields[k],'value')));
 if(Array.isArray(v)){
  check(keys.length===v.length+1&&Array.from({length:v.length},(_,i)=>Object.hasOwn(fields,String(i))).every(Boolean));
  return '['+Array.from({length:v.length},(_,i)=>jcs(fields[String(i)].value,depth+1)).join(',')+']';
 }
 check(keys.every(k=>fields[k].enumerable));
 return '{'+keys.sort().map(k=>jcs(k)+':'+jcs(fields[k].value,depth+1)).join(',')+'}';
}
export const canonical=v=>enc.encode(jcs(v));
export function parse(raw){
 try{
  const text=typeof raw==='string'?raw:dec.decode(raw);check(text[0]!=='\ufeff','invalid_request',422);let i=0;
  function ws(){while(/[\x20\t\r\n]/.test(text[i]||'!'))i++;}
  function str(){const begin=i++;let escaped=false;while(i<text.length){const c=text[i++];if(c==='"'&&!escaped){const s=JSON.parse(text.slice(begin,i));string(s,[...s].length);return s;}escaped=c==='\\'&&!escaped;}throw new ProtocolError('invalid_request',422);}
  function value(depth=0){check(depth<64,'invalid_request',422);ws();const c=text[i];
   if(c==='"')return str();
   if(c==='{'){i++;const out=Object.create(null);ws();if(text[i]==='}'){i++;return out;}while(true){ws();check(text[i]==='"','invalid_request',422);const key=str();check(!Object.hasOwn(out,key),'invalid_request',422);ws();check(text[i++]===':','invalid_request',422);out[key]=value(depth+1);ws();const end=text[i++];if(end==='}')return out;check(end===',','invalid_request',422);}}
   if(c==='['){i++;const out=[];ws();if(text[i]===']'){i++;return out;}while(true){out.push(value(depth+1));ws();const end=text[i++];if(end===']')return out;check(end===',','invalid_request',422);}}
   for(const [word,v] of [['true',true],['false',false],['null',null]])if(text.startsWith(word,i)){i+=word.length;return v;}
   throw new ProtocolError('invalid_request',422);
  }
  const out=value();ws();check(i===text.length,'invalid_request',422);jcs(out);return out;
 }catch(error){throw new ProtocolError('invalid_request',422);}
}
export function b64(bytes){let s='';for(const n of new Uint8Array(bytes))s+=String.fromCharCode(n);return btoa(s).replaceAll('+','-').replaceAll('/','_').replace(/=+$/,'');}
export function unb64(s,length){check(typeof s==='string'&&/^[A-Za-z0-9_-]*$/.test(s));let raw;try{raw=Uint8Array.from(atob(s.replaceAll('-','+').replaceAll('_','/')+'='.repeat((4-s.length%4)%4)),c=>c.charCodeAt(0));}catch{throw new ProtocolError();}check(b64(raw)===s&&(length===undefined||raw.length===length));return raw;}
export const h=async raw=>sha256Bytes(raw);
export const digest=async value=>'sha256:'+hex(await h(canonical(value)));
export const artifactDigest=async raw=>'sha256:'+hex(await h(raw));
export const patterns={hex:/^[0-9a-f]{64}$/,digest:/^sha256:[0-9a-f]{64}$/,record:/^tv1:sha256:[0-9a-f]{64}$/,principal:/^tvp:d:[0-9a-f]{64}$/,decimal:/^(0|[1-9][0-9]{0,15})$/};
export function match(regex,s){return typeof s==='string'&&regex.exec(s)?.[0]===s;}
export const PROFILE='https://timevolt.com/profiles/private-receipt/v1';
export const CLAIMS=Object.freeze(Object.keys(STATEMENT_CATEGORIES));
export const CHECKS=['authenticated-submission','commitment-format','supported-profile','policy-and-quote-adopted'];
export function shape(v,required,optional=[]){check(v&&typeof v==='object'&&!Array.isArray(v)&&required.every(k=>Object.hasOwn(v,k))&&Object.keys(v).every(k=>required.includes(k)||optional.includes(k)));for(const k of optional)if(Object.hasOwn(v,k))check(v[k]!==''&&!(Array.isArray(v[k])&&v[k].length===0)&&!(v[k]&&typeof v[k]==='object'&&Object.keys(v[k]).length===0));return v;}
export function timeValue(s){check(match(/^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z$/,s));const d=new Date(s);check(Number.isFinite(+d)&&d.getUTCFullYear()>0&&d.toISOString()===s);return +d;}
export function ref(v,url=false){shape(v,['id','digest']);string(v.id,url?128:80,1);check(match(patterns.digest,v.digest));}
export function openObject(v,maximum=4096){
 check(v&&typeof v==='object'&&!Array.isArray(v)&&Object.keys(v).length>0);check(canonical(v).length<=maximum,'invalid_request',422);
 function visit(x,depth){
  if(x&&typeof x==='object'){
   check(depth<=4,'invalid_request',422);
   if(Array.isArray(x)){check(x.length<=64,'invalid_request',422);for(const item of x)visit(item,depth+1);}
   else for(const [key,item]of Object.entries(x)){string(key,64,1);visit(item,depth+1);}
  }else if(typeof x==='string')string(x,1024);else check(x===null||typeof x==='boolean');
 }
 visit(v,1);return v;
}
export function validateManifest(v){canonical(v);shape(v,['format','nonce','leaves']);check(v.format==='timevolt-manifest/1'&&match(patterns.hex,v.nonce));check(Array.isArray(v.leaves)&&v.leaves.length>=1&&v.leaves.length<=500,'invalid_request',422);check(v.leaves.every(x=>match(patterns.digest,x)));return v;}
export function validateLeaf(v){canonical(v);shape(v,['format','salt','label','media_type','byte_length','digest'],['declared_capture']);check(v.format==='timevolt-leaf/1'&&match(patterns.hex,v.salt));string(v.label);string(v.media_type);check(match(patterns.decimal,v.byte_length)&&match(patterns.digest,v.digest));if(v.declared_capture!==undefined){check(v.declared_capture&&typeof v.declared_capture==='object'&&!Array.isArray(v.declared_capture));openObject(v.declared_capture,2048);}return v;}
export async function leafDigest(v){validateLeaf(v);return 'sha256:'+hex(await h(concat(enc.encode('TIMEVOLT/LEAF/1\n'),canonical(v))));}
export function deriveSalt(seed,nonce){check(match(patterns.hex,seed)&&match(patterns.hex,nonce));return hex(hmac256(unhex(seed),concat(enc.encode('TIMEVOLT/SALT/1\n'),unhex(nonce))));}
export function validateDeclaration(v){canonical(v);shape(v,['format','declarant','nonce','statement','claim_type','manifest_digest'],['context','claimed_occurrence']);check(v.format==='timevolt-declaration/1'&&match(patterns.principal,v.declarant)&&match(patterns.hex,v.nonce));string(v.statement,16384,1);check(nonblank(v.statement));string(v.claim_type);check(match(/^[a-z0-9]+(\.[a-z0-9-]+)+\.v[0-9]+$/,v.claim_type)&&match(patterns.digest,v.manifest_digest));if(v.context!==undefined){check(v.context&&typeof v.context==='object'&&!Array.isArray(v.context));openObject(v.context);}if(v.claimed_occurrence!==undefined){shape(v.claimed_occurrence,['start','end','basis']);check(timeValue(v.claimed_occurrence.start)<=timeValue(v.claimed_occurrence.end));string(v.claimed_occurrence.basis);}return v;}
export function validateRequest(v){check(canonical(v).length<=16384,'limit_exceeded',413);shape(v,['request_format','submission_nonce','declarant','declarant_salt','declaration_commitment','receipt_profile','service_policy','fee_quote','links']);check(v.request_format==='timevolt-receipt-request/1'&&match(patterns.hex,v.submission_nonce)&&match(patterns.hex,v.declarant_salt)&&match(patterns.principal,v.declarant)&&match(patterns.digest,v.declaration_commitment));ref(v.receipt_profile,true);ref(v.service_policy,true);ref(v.fee_quote);check(Array.isArray(v.links)&&v.links.length<=8);check(!v.links.length,'links_not_supported',422);return v;}
export function validateBody(v){check(canonical(v).length<=2816,'invalid_request',422);shape(v,['protocol','type','issuer','nonce','profile','links','data']);check(v.protocol==='timevolt/1'&&Object.hasOwn(RECORD_TYPES,v.type)&&RECORD_TYPES[v.type].schema==='receipt.v1'&&v.issuer==='tvp:issuer:timevolt'&&match(patterns.hex,v.nonce));ref(v.profile,true);const profile=Object.hasOwn(PROFILES,v.profile.id)?PROFILES[v.profile.id]:null;check(profile&&profile.type===v.type&&profile.schema==='receipt.v1'&&RECORD_TYPES[v.type].profiles.includes(v.profile.id)&&v.profile.digest===profile.digest&&Array.isArray(v.links)&&!v.links.length);const d=shape(v.data,['declaration_commitment','adoption','service_policy','fee_quote','received_at','issued_at','checks','content_assessment']),a=shape(d.adoption,['principal','method','request_digest','adopted_at']);check(match(patterns.digest,d.declaration_commitment)&&match(patterns.digest,a.request_digest)&&match(patterns.principal,a.principal)&&a.method==='receipt-key-capability'&&jcs(d.checks)===jcs(CHECKS)&&d.content_assessment==='unassessed');ref(d.service_policy,true);ref(d.fee_quote);check(timeValue(d.received_at)<=timeValue(a.adopted_at)&&timeValue(a.adopted_at)<=timeValue(d.issued_at));return v;}
export async function declarant(keyId,salt){check(match(patterns.hex,keyId)&&match(patterns.hex,salt));return 'tvp:d:'+hex(await h(concat(enc.encode('TIMEVOLT/DECLARANT/1\n'),unhex(keyId),unhex(salt))));}
export async function declarationCommitment(v){validateDeclaration(v);return 'sha256:'+hex(await h(concat(enc.encode('TIMEVOLT/DECLARATION/1\n'),canonical(v))));}
export async function requestDigest(v){return digest(v&&typeof v==='object'&&!Array.isArray(v)?Object.fromEntries(Object.entries(v).filter(([k])=>k!=='declarant_salt')):v);}
export async function recordId(v){return 'tv1:sha256:'+hex(await h(concat(enc.encode('TIMEVOLT/1\n'),canonical(v))));}
export async function keyId(raw){check(raw instanceof Uint8Array&&raw.length===32);return 'tvk:sha256:'+hex(await h(raw));}
export async function jwkThumbprint(jwk){check(jwk&&typeof jwk==='object'&&jwk.crv==='P-256'&&jwk.kty==='EC');unb64(jwk.x,32);unb64(jwk.y,32);return hex(await h(canonical({crv:jwk.crv,kty:jwk.kty,x:jwk.x,y:jwk.y})));}
export function parseSPKI(raw){check(raw instanceof Uint8Array&&raw.length===44&&hex(raw.slice(0,12))==='302a300506032b6570032100');return raw.slice(12);}
const P=2n**255n-19n,L=2n**252n+27742317777372353535851937790883648493n;
const mod=x=>(x%P+P)%P;function pow(x,n){let r=1n;for(x=mod(x);n;n>>=1n,x=x*x%P)if(n&1n)r=r*x%P;return r;}
const D=mod(-121665n*pow(121666n,P-2n));const little=raw=>BigInt('0x'+hex(Uint8Array.from(raw).reverse()));
export function point(raw){
 check(raw.length===32);const v=little(raw);let y=v&((1n<<255n)-1n);check(y<P);
 const x2=mod((y*y-1n)*pow(mod(D*y*y+1n),P-2n));let x=pow(x2,(P+3n)/8n);
 if(x*x%P!==x2)x=x*pow(2n,(P-1n)/4n)%P;check(x*x%P===x2&&!(x===0n&&(v>>255n)));
 for(let i=0;i<3;i++){const product=mod(D*x*x*y*y),nextX=mod(2n*x*y*pow(1n+product,P-2n));y=mod((y*y+x*x)*pow(1n-product,P-2n));x=nextX;}
 check(x!==0n||y!==1n);
}
export async function verifyRaw(publicKey,message,signature){
 check(publicKey instanceof Uint8Array&&message instanceof Uint8Array&&signature instanceof Uint8Array&&publicKey.length===32&&signature.length===64);
 point(publicKey);point(signature.slice(0,32));check(little(signature.slice(32))<L);
 if(!globalThis.crypto?.subtle){check(ed25519Fallback(publicKey,message,signature));return true;}
 try {
  const key=await crypto.subtle.importKey('raw',publicKey,'Ed25519',false,['verify']);
  check(await crypto.subtle.verify('Ed25519',key,signature,message));
 } catch(error) {
  // Invalid signatures never trigger a weaker verifier. Only missing native support does.
  if(error?.name!=='NotSupportedError')throw error;
  check(ed25519Fallback(publicKey,message,signature));
 }
 return true;
}
export const RECORD_CTY='application/vnd.timevolt.record+json',AUTHORITY_CTY='application/vnd.timevolt.key-authority+json';
export async function protectedHeader(publicKey,{cty=RECORD_CTY}={}){check([RECORD_CTY,AUTHORITY_CTY].includes(cty));return {alg:'Ed25519',cty,kid:await keyId(publicKey),typ:'timevolt+jws'};}
export async function signingInput(body,publicKey,{receipt=true,cty=RECORD_CTY}={}){if(receipt){check(cty===RECORD_CTY);validateBody(body);}const protectedB64=b64(canonical(await protectedHeader(publicKey,{cty}))),payload=b64(canonical(body)),message=enc.encode(protectedB64+'.'+payload);check(message.length<=4096,'invalid_request',422);return {protected:protectedB64,payload,message};}
// Generic byte helpers do not assert receipt/profile or trust-root conformance.
export async function signEnvelope(body,publicKey,signer,{cty=RECORD_CTY}={}){const input=await signingInput(body,publicKey,{receipt:false,cty}),signature=await signer(input.message);await verifyRaw(publicKey,input.message,signature);return {payload:input.payload,signatures:[{protected:input.protected,signature:b64(signature)}]};}
export async function sign(body,publicKey,signer){validateBody(body);return {id:await recordId(body),jws:await signEnvelope(body,publicKey,signer)};}
export function envelopeParts(jws,{cty=RECORD_CTY}={}){
 check([RECORD_CTY,AUTHORITY_CTY].includes(cty));
 shape(jws,['payload','signatures']);check(Array.isArray(jws.signatures)&&jws.signatures.length===1);
 const s=shape(jws.signatures[0],['protected','signature']);check(typeof s.protected==='string'&&typeof jws.payload==='string');check(s.protected.length+1+jws.payload.length<=4096,'invalid_request',422);
 const headerRaw=unb64(s.protected),header=parse(headerRaw);shape(header,['alg','cty','kid','typ']);
 check(hex(headerRaw)===hex(canonical(header))&&header.alg==='Ed25519'&&header.cty===cty&&header.typ==='timevolt+jws'&&match(/^tvk:sha256:[0-9a-f]{64}$/,header.kid));
 const raw=unb64(jws.payload),body=parse(raw);check(hex(raw)===hex(canonical(body)));
 return {s,header,body,signature:unb64(s.signature,64)};
}
export async function verifyEnvelope(jws,publicKey,{cty=RECORD_CTY}={}){const p=envelopeParts(jws,{cty});check(jcs(p.header)===jcs(await protectedHeader(publicKey,{cty})));await verifyRaw(publicKey,enc.encode(p.s.protected+'.'+jws.payload),p.signature);return p.body;}
export async function verifyJWS(jws,publicKey){const body=await verifyEnvelope(jws,publicKey);validateBody(body);return body;}
export async function envelopeDigest(jws){const {s}=envelopeParts(jws);return h(enc.encode(s.protected+'.'+jws.payload+'.'+s.signature));}
export async function anchorMaterial(id,jws){check(match(patterns.record,id));const {body}=envelopeParts(jws);check(await recordId(body)===id);const out=concat(enc.encode('TIMEVOLT/ANCHOR/1\n'),unhex(id.split(':').at(-1)),await envelopeDigest(jws));check(out.length===82);return out;}
