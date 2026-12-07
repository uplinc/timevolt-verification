// Caller-pinned roots only. proofTimes must come from independently verified proofs.
import * as c from './protocol-v1.mjs';
export async function validateAuthority(body){
 c.canonical(body);c.shape(body,['format','issuer','kid','alg','public_key','not_before','status','allowed_profiles'],['cutoff']);
 c.check(body.format==='timevolt-key-authority/1'&&body.alg==='Ed25519');c.string(body.issuer,80,1);
 const publicKey=c.unb64(body.public_key,32);c.check(body.kid===await c.keyId(publicKey));c.point(publicKey);c.timeValue(body.not_before);
 c.check(['active','retired','compromised'].includes(body.status)&&('cutoff'in body)===(body.status!=='active'));if('cutoff'in body)c.timeValue(body.cutoff);
 c.check(Array.isArray(body.allowed_profiles));for(const profile of body.allowed_profiles)c.string(profile,128,1);return body;
}
export async function verifyAuthority(jws,rootPublicKey){c.check(c.canonical(jws).length<=4096);return validateAuthority(await c.verifyEnvelope(jws,rootPublicKey,{cty:c.AUTHORITY_CTY}));}
export async function authorizeReceipt(body,publicKey,chain,rootPublicKey,proofTimes=[]){
 c.validateBody(body);return authorizeIssuer(body,publicKey,chain,rootPublicKey,proofTimes);
}
// Envelope/key-history rules are known even when record semantics are newer.
export async function authorizeIssuer(body,publicKey,chain,rootPublicKey,proofTimes=[]){
 c.string(body.issuer,80,1);c.ref(body.profile,true);c.check(Array.isArray(chain)&&chain.length>=1&&chain.length<=16);
 const records=await Promise.all(chain.map(x=>verifyAuthority(x,rootPublicKey))),kid=await c.keyId(publicKey),candidates=records.filter(x=>x.kid===kid);c.check(candidates.length>0);
 const latest=candidates.map(x=>x.not_before).sort().at(-1),governing=candidates.filter(x=>x.not_before===latest);c.check(new Set(governing.map(x=>c.jcs(x))).size===1);const record=governing[0];
 c.check(record.issuer===body.issuer&&record.public_key===c.b64(publicKey)&&record.allowed_profiles.includes(body.profile.id));
 const times=proofTimes.map(c.timeValue),notBefore=candidates.map(x=>x.not_before).sort()[0],cutoffs=candidates.filter(x=>'cutoff'in x).map(x=>x.cutoff).sort(),cutoff=cutoffs[0];
 if(times.length)c.check(Math.min(...times)>=c.timeValue(notBefore),'proof_before_authority');
 if(cutoff!==undefined)c.check(times.length>0&&Math.min(...times)<c.timeValue(cutoff));
 const status=candidates.some(x=>x.status==='compromised')?'compromised':cutoff!==undefined?'retired':'active';
 return {kid:record.kid,status,not_before:notBefore,governing_not_before:record.not_before,valid:times.length>0,pending:!times.length,...(cutoff!==undefined?{cutoff}:{})};
}
