import {timeValue} from './protocol-v1.mjs';
// A saved header proves inclusion, not six active-chain confirmations.
export function sixConfirmations(observation,verification){
 try{
  const bitcoin=observation?.bitcoin,sources=observation?.chain_checks;
  if(!verification?.bitcoin?.complete||observation.bitcoin_status!=='confirmation-policy-met'||!bitcoin||!Array.isArray(sources)||sources.length!==2||new Set(sources.map(x=>x.source)).size!==2)return false;
  timeValue(observation.checked_at);const height=Number(bitcoin.height);if(!Number.isSafeInteger(height))return false;
  return sources.every(x=>{
   timeValue(x.checked_at);const tip=Number(x.tip_height),confirmations=Number(x.confirmations);
   return ['mempool.space','blockstream.info'].includes(x.source)&&x.in_best_chain===true&&x.active_hash_at_height===bitcoin.block_hash&&x.block_hash===bitcoin.block_hash&&Number(x.block_height)===height&&Number.isSafeInteger(tip)&&Number.isSafeInteger(confirmations)&&confirmations===tip-height+1&&confirmations>=6;
  });
 }catch{return false;}
}
