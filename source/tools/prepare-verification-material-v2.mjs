// Local deposit preparation only. No network, signing, provider or publish client.
import fs from 'node:fs';import path from 'node:path';import {createHash}from'node:crypto';import {execFileSync}from'node:child_process';
import {build}from'../staging/node_modules/esbuild/lib/main.js';
import {TSA_PINS}from'../staging/src/trust.mjs';
import {parseArgs} from 'node:util';
import {verifyPublicAuthority} from './verify-public-authority.mjs';
const root=path.resolve(import.meta.dirname,'..');
const {values:args}=parseArgs({options:{'out':{type:'string'},'authority-dir':{type:'string'},'fingerprint':{type:'string'},'require-complete':{type:'boolean'}}});
const out=args.out?path.resolve(args.out):path.join(root,'staging/verification-material-v2-review');
const authorityDir=args['authority-dir']&&path.resolve(args['authority-dir']);
if(Boolean(authorityDir)!==Boolean(args.fingerprint)||authorityDir&&!args.out)throw Error('For a real authority supply --authority-dir, --fingerprint, and --out.');
if(args.out&&(fs.existsSync(out)||fs.existsSync(out+'.zip')))throw Error('Use a new output path.');
const qualification=authorityDir?await verifyPublicAuthority(authorityDir,args.fingerprint):null;
const rootPin=qualification?JSON.parse(fs.readFileSync(path.join(authorityDir,'root-pin.json'))):null;
const authorityEvidence=qualification?JSON.parse(fs.readFileSync(path.join(authorityDir,'EVIDENCE.json'))):null;
const sha=raw=>createHash('sha256').update(raw).digest('hex'),files=new Map(),bytes=s=>Buffer.from(s);
const put=(name,raw)=>{if(files.has(name)||name.includes('..'))throw Error('duplicate/unsafe public path');files.set(name,Buffer.from(raw));};
const json=(name,value)=>put(name,JSON.stringify(value,null,2)+'\n');
const issuer=qualification?Buffer.from(qualification.authority.public_key,'base64url'):Buffer.from('8a55c650693cea86e627abf1859ed78d53e1076ec30b34df8d105de4a99aad6c','hex');
if(sha(issuer)!==(qualification?qualification.authority.kid.replace('tvk:sha256:',''):'c302de1757bb67de37508b5211e2184354a15b6108908fc3023908c85b11d484'))throw Error('issuer public input changed');
json('keys/operational-issuer.json',{raw_public_key_hex:issuer.toString('hex'),fingerprint:sha(issuer),trust:qualification?'Root-signed receipt authority included in keys/authority. Check the signed record and current history before relying on the key.':'Awaiting a separately reviewed root-signed authority.'});
put('keys/operational-issuer.spki',Buffer.concat([Buffer.from('302a300506032b6570032100','hex'),issuer]));
const history=qualification?[{kid:qualification.authority.kid,status:qualification.authority.status,not_before:qualification.authority.not_before,record:'authority/authority.jws.json',sha256:qualification.authority_jws_sha256,evidence:'authority/EVIDENCE.json'}]:[];
json('keys/HISTORY.json',{complete:false,history,missing:qualification?['independently reconciled full history including any later key events']:['independently published root pin','every signed authority record including retired/compromised history','authority evidence sidecars'],rule:'The earliest not_before and immutable earliest cutoff govern; later active records cannot erase a cutoff.'});
if(qualification){
 const readPublic=name=>fs.readFileSync(path.join(authorityDir,name));
 const proofFiles=['root-pin.json','published-root-fingerprint.md','authority.jws.json','api-contract.json','EVIDENCE.json','bitcoin/CHECK.json','bitcoin/authority.ots','bitcoin/authority.pending.ots','bitcoin/block-header.bin','bitcoin/alice.calendar-response.bin','bitcoin/bob.calendar-response.bin'];
 proofFiles.push(...qualification.upgrade_files);
 for(const [provider,proof] of Object.entries(authorityEvidence.timestamp_proofs)){
  for(const file of ['request.der','response.tsr','token.der',...proof.certificates])proofFiles.push(provider+'/'+file);
 }
 for(const name of proofFiles)put('keys/authority/'+name,readPublic(name));
}
for(const [name,pin]of Object.entries(TSA_PINS)){
 const raw=Buffer.from(pin.root_der,'base64');if(sha(raw)!==pin.root_sha256)throw Error('TSA root mismatch');
 put('tsa/'+name+'/root.der',raw);json('tsa/'+name+'/pin.json',{...pin,root_der:undefined});
}
for(const version of ['timevolt-1','timevolt-2'])for(const name of fs.readdirSync(path.join(root,'contracts',version)).sort()){
 if(name.endsWith('.schema.json')||['profile.json','service-policy.json','standing-zero-quote.json','BUILD_INPUTS.json'].includes(name))put('contracts/'+version+'/'+name,fs.readFileSync(path.join(root,'contracts',version,name)));
}
for(const name of ['private-receipt-v1.semantics.txt','private-receipt-v2.semantics.txt'])put('semantics/'+name,fs.readFileSync(path.join(root,'docs/protocol/profiles',name)));
const sources=['reader/v2/main.mjs','reader/v2/template.html','packages/sdk/src/protocol-files-v2.mjs','packages/sdk/src/protocol-files.mjs','packages/sdk/src/protocol-v1.mjs','packages/sdk/src/browser-crypto.mjs','packages/sdk/src/protocol-registry.mjs','packages/sdk/src/protocol-pins.mjs','packages/sdk/src/protocol-authority.mjs','packages/sdk/src/protocol-dispatch.mjs','packages/sdk/src/reader-trust-v1.mjs','packages/sdk/src/schema-v2.mjs','packages/sdk/src/status-observation.mjs','packages/sdk/src/evidence-checker-v1.mjs','packages/certificate/v2/checker.mjs','packages/certificate/v2/model.mjs','packages/certificate/v1/checker.mjs','packages/certificate/model.mjs','staging/src/verify.mjs','staging/src/trust.mjs','staging/package.json','staging/package-lock.json','packages/certificate/package.json','packages/certificate/package-lock.json','tools/prepare-verification-material-v2.mjs'];
for(const name of sources)put('source/'+name,fs.readFileSync(path.join(root,name)));
put('LICENSE',fs.readFileSync(path.join(root,'reader/LICENSE')));put('THIRD_PARTY_NOTICES.txt',fs.readFileSync(path.join(root,'reader/v1/THIRD_PARTY_NOTICES.txt')));
for(const name of ['pdfjs-dist','pako']){const dir=path.join(root,'packages/certificate/node_modules',name);const license=['LICENSE','LICENSE.md','LICENSE.txt'].find(n=>fs.existsSync(path.join(dir,n)));if(license)put('licenses/'+name+'.txt',fs.readFileSync(path.join(dir,license)));}
const compiled=await build({absWorkingDir:root,entryPoints:[path.join(root,'reader/v2/main.mjs')],bundle:true,write:false,format:'iife',platform:'browser',target:'es2022',legalComments:'inline',metafile:Boolean(qualification)});
const worker=fs.readFileSync(path.join(root,'packages/certificate/assets/pdf.worker.mjs')).toString('base64');
function html(pin,testOnly){const script=('globalThis.TV_PUBLIC_READER_BUILD='+JSON.stringify({pin,testOnly})+';globalThis.TV_PUBLIC_READER_WORKER='+JSON.stringify(worker)+';\n'+compiled.outputFiles[0].text).replaceAll('</script','<\\/script');return fs.readFileSync(path.join(root,'reader/v2/template.html'),'utf8').replace('sha256-READER_SCRIPT_HASH','sha256-'+createHash('sha256').update(script).digest('base64')).replace('READER_SCRIPT',()=>script);}
put('reader/timevolt-reader.html',html(rootPin,false));
const bundleCli=entry=>build({absWorkingDir:root,entryPoints:[path.join(root,entry)],bundle:true,write:false,format:'esm',platform:'node',target:'node20',legalComments:'inline',metafile:Boolean(qualification),banner:{js:'import {createRequire} from "node:module"; const require = createRequire(import.meta.url);'}});
const cli=await bundleCli('reader/v2/cli.mjs');put('reader/verify-receipt.mjs',cli.outputFiles[0].contents);put('source/reader/v2/cli.mjs',fs.readFileSync(path.join(root,'reader/v2/cli.mjs')));
if(qualification){
 const authorityCli=await bundleCli('tools/verify-public-authority.mjs');
 put('reader/verify-authority.mjs',authorityCli.outputFiles[0].contents);
 const usedSources=new Set([...Object.keys(compiled.metafile.inputs),...Object.keys(cli.metafile.inputs),...Object.keys(authorityCli.metafile.inputs),'packages/certificate/assets/pdf.worker.mjs']);
 for(const name of [...usedSources].sort()){
  if(!/^(packages|reader|staging\/src|tools)\//.test(name)||name.includes('/node_modules/')||files.has('source/'+name))continue;
  put('source/'+name,fs.readFileSync(path.join(root,name)));
 }
 const dependencies=new Map();
 for(const input of usedSources){
  const dependency=[...input.matchAll(/node_modules\/((?:@[^/]+\/)?[^/]+)/g)].at(-1);
  if(dependency)dependencies.set(input.slice(0,dependency.index)+dependency[0],dependency[1]);
 }
 for(const [location,name] of [...dependencies].sort()){
  const dir=path.join(root,location);
  const license=fs.readdirSync(dir).find(file=>/^licen[cs]e(\.|$)/i.test(file));
  if(!license)continue;
  const raw=fs.readFileSync(path.join(dir,license));
  const label='licenses/'+name.replace('/','-');
  const original=files.get(label+'.txt');
  if(!original)put(label+'.txt',raw);
  else if(!original.equals(raw)&&!files.has(label+'-'+sha(raw)+'.txt'))put(label+'-'+sha(raw)+'.txt',raw);
 }
 put('README.md',bytes(`# Timevolt verification material\n\nThe offline browser reader is in \`reader/timevolt-reader.html\`. Open it locally, then choose a saved receipt. You can compare the embedded root fingerprint with the [founder’s public fingerprint](${authorityEvidence.root_publication}).\n\nThe archive includes the first root-signed receipt authority, the signed DigiCert and Sigstore timestamps, and the saved Bitcoin proof. To check the authority with Node.js 20 or later, run \`node reader/verify-authority.mjs keys/authority FINGERPRINT\` using the fingerprint from the independent publication. This works without an installed package or a connection to Timevolt.\n\nThe Bitcoin proof checks inclusion using its saved block header. A separate current-chain check is needed to confirm the block is still on the active chain. Saved contents cover the included key record and can predate newer key decisions.\n`));
}
const pub='3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c';put('examples/TEST-reader.html',html({format:'timevolt-root-pin/1',public_key_hex:pub,fingerprint:sha(Buffer.from(pub,'hex'))},true));
put('reader/legacy-timevolt-reader.html',fs.readFileSync(path.join(root,'reader/v1/timevolt-reader.html')));
json('PUBLICATION_STATUS.json',{prepared:true,published:false,deposited:false,production_ready:false,receipt_revision:'19 candidate',retention:'forever; append-only public history',customer_data:false,legacy_reader:'Preserved byte-for-byte existing reader; its embedded trust snapshot is historical, not current. New candidate does not silently repin it.',
 destinations:[{url:'https://timevolt.com/receipt-format/verification-material/',status:'proposed convenience copy'},{url:'https://github.com/uplinc/timevolt-verification',status:'proposed public source release'},{url:'https://archive.org/details/timevolt-verification-material',status:'proposed independent full-file deposit; no accession exists here'},{name:'Zenodo Timevolt verification material',status:'independent full-file deposit; DOI unassigned'}],
 verified_authority:qualification?{authority_path:'keys/authority/authority.jws.json',evidence_path:'keys/authority/EVIDENCE.json',root_fingerprint:qualification.root_fingerprint,sha256:qualification.authority_jws_sha256}:undefined,
 missing:[...(qualification?[]:['root qualification, independently published fingerprint and actual root-signed profile/2 authority','authority TSA/OTS evidence sidecars']),'verified historical TSA intermediate/policy/revocation material coverage','reviewed public conformance vectors and complete historical key inventory','named preservation custodian/successor','actual independent deposits and anonymous read-back'],
 offline_limits:['Saved inclusion is not today’s active chain.','Offline key history cannot reveal a later retirement or compromise.','No per-timevolt lookup or public issuance log is needed.']});
put('DEPOSIT_RUNBOOK.md',bytes('# Public verification release - review only\n\nKeep public keys, all authority history and sidecars, TSA chains/policies/revocation evidence, immutable documents, schemas, readers, source, licenses, vectors and manifests forever. Never include customer receipts, openings, private keys, secrets or a per-issuance index.\n\n1. Founder confirms namespace, archive destinations and a preservation custodian/successor.\n2. Supervisor verifies real root qualification, independently published fingerprint, signed authorities (profile/2 included), evidence sidecars and the complete historical inventory. Fill every PUBLICATION_STATUS missing item; do not fabricate empty history as complete.\n3. Rebuild readers with the reviewed pin, review source/dependency lock, regenerate and independently verify checksums. Complete real receipt offline and physical-device tests.\n4. Before first production use, obtain publication approval and deposit actual immutable files plus manifest in the public source release and independent archive(s), not only links or hashes. Obtain DOI/accession and retention terms.\n5. Another operator downloads anonymously from each independent deposit, verifies every byte, and checks a saved complete receipt with Timevolt unavailable. Record locations, dates, manifest hashes and offline/current-trust limits. Only then pass archive gate.\n6. Append every later key event, authority sidecar and reader/policy release; retain all old bytes. Periodically test redundant full-file retrieval and succession. No public issuance log is commissioned.\n'));
json('MANIFEST.json',Object.fromEntries([...files].sort(([a],[b])=>a.localeCompare(b)).map(([name,raw])=>[name,sha(raw)])));
// Positive allowlist: only the above public files may enter the deposit ZIP.
fs.mkdirSync(out,{recursive:true});for(const [name,raw]of files){fs.mkdirSync(path.dirname(path.join(out,name)),{recursive:true});fs.writeFileSync(path.join(out,name),raw);}
const names=[...files.keys()].sort();
if(!args.out)fs.writeFileSync(path.join(root,'staging/verification-material-v2-filelist.json'),JSON.stringify(names));
execFileSync('python3',['-c',`import json, pathlib, sys, zipfile
root = pathlib.Path(sys.argv[1])
with zipfile.ZipFile(str(root) + '.zip', 'w', zipfile.ZIP_DEFLATED) as archive:
    for name in json.load(sys.stdin):
        entry = zipfile.ZipInfo(name, (2026, 11, 2, 0, 0, 0))
        entry.external_attr = 0o100644 << 16
        archive.writestr(entry, (root / name).read_bytes(), compress_type=zipfile.ZIP_DEFLATED)
`,out],{input:JSON.stringify(names)});
console.log(JSON.stringify({files:files.size,manifest_sha256:sha(files.get('MANIFEST.json')),zip_sha256:sha(fs.readFileSync(out+'.zip')),ready:false,network:false}));
if(args['require-complete'])throw Error('Deposit blocked: PUBLICATION_STATUS missing items require review and real public inputs.');
