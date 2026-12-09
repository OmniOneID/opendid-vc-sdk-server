# Changelog

## [Released] (v1.0.0)

### 🚀 New Features

- Initial release of the OpenDID VC SDK
  - Parse and validate Verifiable Credential (VC) and Verifiable Presentation (VP) data models
  - Cryptographic signature verification (Secp256r1 / ECDSA)
  - Proof verification with a pluggable verifier architecture
  - Claim-level signature verification with `proofValueList` (one issuer signature per claim, for selective disclosure)
  - VP/VC validity period checking
  - Structured error codes (`OpenDIDVCErrorCode`) for all SDK exceptions; see [OpenDIDVCSDKError.md](docs/api/OpenDIDVCSDKError.md)
