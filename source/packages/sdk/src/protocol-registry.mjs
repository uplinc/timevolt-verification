// Reviewed protocol data. New entries require semantic/security review; no receipt is reinterpreted.
import {PROFILE_DIGEST} from './protocol-pins.mjs';
export const RECORD_TYPES=Object.freeze({
 'com.timevolt.receipt.v1':Object.freeze({schema:'receipt.v1',profiles:Object.freeze(['https://timevolt.com/profiles/private-receipt/v1'])})
});
export const PROFILES=Object.freeze({
 'https://timevolt.com/profiles/private-receipt/v1':Object.freeze({type:'com.timevolt.receipt.v1',digest:PROFILE_DIGEST,schema:'receipt.v1'})
});
export const STATEMENT_CATEGORIES=Object.freeze({
 'com.timevolt.files.v1':Object.freeze({label:'Files',template:'These files are ___.'}),
 'com.timevolt.rental.before.v1':Object.freeze({label:'Moving in',template:'These photos show ___ (place) when I moved in on {date}.'}),
 'com.timevolt.rental.after.v1':Object.freeze({label:'Moving out',template:'These photos show ___ (place) when I moved out and returned the keys on {date}.'}),
 'com.timevolt.document.draft.v1':Object.freeze({label:'Document draft',template:'This is my ___ (document) as of today.'}),
 'com.timevolt.creative.work.v1':Object.freeze({label:'Creative work',template:'This is my ___ (work), as it existed when I made this timevolt.'}),
 'com.timevolt.condition.v1':Object.freeze({label:'Condition',template:'These photos show the condition of ___ (item) on {date}.'}),
 'com.timevolt.sent.v1':Object.freeze({label:'Sent',template:'This is the ___ I sent to ___ on {date}.'})
});
export const LINK_RELATIONS=Object.freeze({});
export const REQUIRED_EXTENSIONS=Object.freeze({});
export const RECEIPT_FORMATS=Object.freeze({'timevolt-receipt-file/1':Object.freeze({protocol:'timevolt/1'})});
