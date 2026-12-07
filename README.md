# Timevolt verification material

The offline browser reader is in `reader/timevolt-reader.html`. Open it locally, then choose a saved receipt. You can compare the embedded root fingerprint with the [founder’s public fingerprint](https://gist.github.com/uplinc/6f8b66816081f7ba5c8c7274ed1ce735).

The archive includes the first root-signed receipt authority, the signed DigiCert and Sigstore timestamps, and the saved Bitcoin proof. To check the authority with Node.js 20 or later, run `node reader/verify-authority.mjs keys/authority FINGERPRINT` using the fingerprint from the independent publication. This works without an installed package or a connection to Timevolt.

The Bitcoin proof checks inclusion using its saved block header. A separate current-chain check is needed to confirm the block is still on the active chain. Saved contents cover the included key record and can predate newer key decisions.
