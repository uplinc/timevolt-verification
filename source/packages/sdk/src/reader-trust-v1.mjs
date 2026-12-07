// Trust is a build input, never supplied by a receipt, API or URL.
import * as c from './protocol-v1.mjs';
import {verifyAuthority} from './protocol-authority.mjs';
export const TEST_ROOT='3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c';
export const ISSUER_FINGERPRINT='c302de1757bb67de37508b5211e2184354a15b6108908fc3023908c85b11d484';
export async function rootInput(config,{testOnly=false}={}){
 c.check(config&&typeof config==='object','root_pin_missing');
 c.shape(config,['format','public_key_hex','fingerprint']);c.check(config.format==='timevolt-root-pin/1');
 c.check(c.match(c.patterns.hex,config.public_key_hex)&&c.match(c.patterns.hex,config.fingerprint),'root_pin_invalid');
 const raw=c.unhex(config.public_key_hex);c.point(raw);c.check(c.hex(await c.h(raw))===config.fingerprint,'root_pin_mismatch');
 c.check(config.fingerprint!==ISSUER_FINGERPRINT,'issuer_is_not_root');
 c.check(testOnly?config.public_key_hex===TEST_ROOT:config.public_key_hex!==TEST_ROOT,'test_root_forbidden');return raw;
}
export async function authenticatedIssuer(receipt,root){
 await Promise.all(receipt.key_authority.map(a=>verifyAuthority(a,root)));
 const kid=c.envelopeParts(receipt.jws).header.kid;
 const records=receipt.key_authority.map(a=>c.envelopeParts(a,{cty:c.AUTHORITY_CTY}).body).filter(x=>x.kid===kid);
 c.check(records.length>0,'issuer_not_authorized');return c.unb64(records[0].public_key,32);
}
