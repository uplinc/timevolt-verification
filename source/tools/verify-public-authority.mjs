// Offline verifier for the root-signed production authority and its public proofs.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {createHash} from 'node:crypto';
import {fileURLToPath} from 'node:url';
import * as asn1 from '../staging/node_modules/asn1js/build/index.js';
import * as pki from '../staging/node_modules/pkijs/build/index.js';
import * as c from '../packages/sdk/src/protocol-v1.mjs';
import {verifyAuthority} from '../packages/sdk/src/protocol-authority.mjs';
import {rootInput} from '../packages/sdk/src/reader-trust-v1.mjs';
import {verifyBitcoin, verifyTimestamp} from '../staging/src/verify.mjs';

const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');
const providers = ['digicert', 'sigstore'];
const domain = Buffer.from('TIMEVOLT/KEY-AUTHORITY-EVIDENCE/1\n');
export const authorityCalendars = ['alice', 'bob'].map(name => `https://${name}.btc.calendar.opentimestamps.org`);

function schemaDer(raw) {
  const parsed = asn1.fromBER(raw);
  assert.equal(parsed.offset, raw.length, 'Invalid or trailing ASN.1 bytes');
  return parsed.result;
}

export async function verifyPublicAuthority(directory, independentlyPublishedFingerprint) {
  assert.match(independentlyPublishedFingerprint, /^[0-9a-f]{64}$/);
  const root = path.resolve(directory);
  const file = name => fs.readFileSync(path.join(root, name));
  const pin = c.parse(file('root-pin.json'));
  assert.equal(pin.fingerprint, independentlyPublishedFingerprint, 'Root fingerprint differs from the independent publication');
  const key = await rootInput(pin);
  const rawAuthority = file('authority.jws.json');
  const jws = c.parse(rawAuthority);
  assert.deepEqual(Buffer.from(c.canonical(jws)), rawAuthority, 'Authority is not canonical');
  const authority = await verifyAuthority(jws, key);
  const evidence = JSON.parse(file('EVIDENCE.json'));
  const preimage = Buffer.concat([domain, rawAuthority]);
  const imprint = sha256(preimage);
  assert.equal(evidence.format, 'timevolt-public-authority-evidence/1');
  assert.equal(evidence.authority_jws_sha256, sha256(rawAuthority));
  assert.equal(evidence.imprint_sha256, imprint);
  assert.equal(evidence.root_fingerprint, pin.fingerprint);
  assert.equal(c.jcs(evidence.authority), c.jcs(authority));
  assert.deepEqual(Object.keys(evidence.timestamp_proofs).sort(), providers);

  const timestamps = [];
  for (const provider of providers) {
    const request = new pki.TimeStampReq({schema: schemaDer(file(provider + '/request.der'))});
    assert.equal(request.messageImprint.hashAlgorithm.algorithmId, '2.16.840.1.101.3.4.2.1');
    assert.equal(Buffer.from(request.messageImprint.hashedMessage.getValue()).toString('hex'), imprint);
    const nonce = request.nonce.toBigInt().toString(16);
    const proof = evidence.timestamp_proofs[provider];
    assert.equal(proof.nonce_hex, nonce);
    const responseRaw = file(provider + '/response.tsr');
    const response = new pki.TimeStampResp({schema: schemaDer(responseRaw)});
    assert.deepEqual(Buffer.from(response.timeStampToken.toSchema().toBER(false)), file(provider + '/token.der'));
    const content = new pki.SignedData({schema: response.timeStampToken.content});
    const expectedCerts = content.certificates.filter(cert => cert instanceof pki.Certificate)
      .map(cert => 'cert-' + sha256(Buffer.from(cert.toSchema().toBER(false))) + '.der');
    assert.deepEqual([...proof.certificates].sort(), expectedCerts.sort());
    for (const name of expectedCerts) {
      assert.equal(sha256(file(provider + '/' + name)), name.slice(5, -4));
    }
    const checked = await verifyTimestamp({provider, nonce_hex: nonce, response_der: responseRaw.toString('base64')},
                                          imprint, preimage);
    assert.deepEqual(checked, proof.validation);
    assert(c.timeValue(checked.authority_time) < c.timeValue(authority.not_before));
    timestamps.push(checked);
  }
  assert.equal(new Set(timestamps.map(item => item.root_sha256)).size, providers.length);

  const snapshot = JSON.parse(file('bitcoin/CHECK.json'));
  assert.equal(snapshot.imprint, imprint);
  assert.equal(file('bitcoin/block-header.bin').toString('hex'), snapshot.bitcoin.header);
  const pending = await verifyBitcoin(file('bitcoin/authority.pending.ots').toString('base64'), imprint, null);
  assert.deepEqual(pending.pending_calendars.map(item => item.uri).sort(), authorityCalendars);
  const upgradeFiles = [];
  for (const calendar of authorityCalendars) {
    const branch = pending.pending_calendars.find(item => item.uri === calendar);
    const upgrade = snapshot.calendar_upgrades.find(item => item.calendar === calendar);
    assert.equal(upgrade.commitment, branch.commitment);
    assert.equal(upgrade.status, 'parsed');
    const name = new URL(calendar).hostname.split('.')[0];
    const upgradeFile = `bitcoin/${name}-upgrade-${branch.commitment.slice(0, 16)}.bin`;
    assert.equal(upgrade.response_file, path.basename(upgradeFile));
    assert.equal(sha256(file(upgradeFile)), upgrade.sha256);
    upgradeFiles.push(upgradeFile);
  }
  const bitcoin = await verifyBitcoin(file('bitcoin/authority.ots').toString('base64'), imprint, snapshot.bitcoin);
  assert(bitcoin.complete);
  assert.deepEqual(bitcoin, snapshot.inclusion);
  return {offline: true, root_fingerprint: pin.fingerprint, authority_jws_sha256: sha256(rawAuthority),
          authority, timestamps, bitcoin, upgrade_files: upgradeFiles, current_chain_checked: false};
}

if (process.argv[1] && fileURLToPath(import.meta.url) === path.resolve(process.argv[1])) {
  try {
    if (process.argv.length !== 4) throw Error('Usage: verify-authority.mjs authority-directory externally-published-fingerprint');
    globalThis.fetch = async () => { throw Error('Offline verifier'); };
    console.log(JSON.stringify(await verifyPublicAuthority(process.argv[2], process.argv[3]), null, 2));
  } catch (error) {
    console.error(error.message);
    process.exitCode = 1;
  }
}
