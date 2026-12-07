// Full offline checker entry: same signature, authority, TSA and OTS implementation
// used by the reader and check page. Bundle its ASN.1/PKI dependencies for release.
// Low-level protocol-files helpers alone do not assert timestamp verification.
export {verifyTimevolt as checkReceipt} from '../../../staging/src/protocol-v1-verify.mjs';
export {NEWER_FORMAT_MESSAGE,dispatchReceipt} from './protocol-dispatch.mjs';
export {RECORD_TYPES,PROFILES,STATEMENT_CATEGORIES} from './protocol-registry.mjs';
