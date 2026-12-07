// Audited 2.3.0 implementation; strict RFC 8032, never ZIP215 consensus mode.
import { ed25519 } from '@noble/curves/ed25519.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { hmac } from '@noble/hashes/hmac.js';

export function ed25519Fallback(publicKey, message, signature) {
  return ed25519.verify(signature, message, publicKey, {zip215:false});
}
export function sha256Bytes(bytes) { return sha256(bytes); }
export function hmac256(key, data) { return hmac(sha256, key, data); }
export async function hashFile(file, {chunkBytes=1024*1024, progress=()=>{}}={}) {
  if(!Number.isSafeInteger(chunkBytes)||chunkBytes<1||chunkBytes>4*1024*1024)throw Error('Invalid chunk size');
  const hash=sha256.create();
  try {
    for(let start=0;start<file.size;start+=chunkBytes){
      const end=Math.min(start+chunkBytes,file.size);
      hash.update(new Uint8Array(await file.slice(start,end).arrayBuffer()));
      progress(end,file.size);
    }
    return hash.digest();
  } finally { hash.destroy(); }
}
