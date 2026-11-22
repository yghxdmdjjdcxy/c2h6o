# C2H6O signature pack

`c2h6o-signatures.json` is the local fallback engine database. `c2h6o-signatures.sig` is a base64 RSA-2048 PKCS#1 v1.5 SHA-256 signature over the exact JSON bytes. The service pins the public key in `service/C2H6O.Service/ScanEngine.cs`; a pack with a bad signature is rejected and the embedded EICAR rule is used instead.

Deployment paths (checked in order):

1. `C:\C2H6O\signatures\c2h6o-signatures.json` and `.sig`
2. `<install root>\signatures\c2h6o-signatures.json` and `.sig`

The installer ships the pack under `<install root>\signatures`. Updating a pack only writes data; the service never executes code from the pack.

For production, rotate the key and embed the new public key in `ScanEngine.cs`; keep the private key offline. The current pack is a development artifact for the 0.2.2 MVP.
