---
puppeteer:
    pdf:
        format: A4
        displayHeaderFooter: true
        landscape: false
        scale: 0.8
        margin:
            top: 1.2cm
            right: 1cm
            bottom: 1cm
            left: 1cm
    image:
        quality: 100
        fullPage: false
---

OpenDID VC SDK Error
==

- Subject: OpenDIDVCSDKError
- Author: OpenSource Development Team
- Date: 2026-07-21
- Version: v1.0.0

| Version | Date       | Changes         |
|---------|------------| --------------- |
| v1.0.0  | 2026-07-21 | Initial version |

<div style="page-break-after: always;"></div>

# Table of Contents
- [Model](#model)
  - [Error Response](#error-response)
- [Error Code](#error-code)
  - [1. OpenDID VC SDK](#1-opendid-vc-sdk)
    - [1.1. VP/VC Verification (01xxx)](#11-vpvc-verification-01xxx)
    - [1.2. Proof / Signature Verification (02xxx)](#12-proof--signature-verification-02xxx)
    - [1.3. Cryptographic / Key Operations (03xxx)](#13-cryptographic--key-operations-03xxx)
    - [1.4. Data / Utility (04xxx)](#14-data--utility-04xxx)
    - [1.5. General (99xxx)](#15-general-99xxx)

# Model

## Error Response

### Description

`OpenDIDVCException` is a checked exception class thrown when an error occurs within the OpenDID VC SDK. It extends `Exception` and carries structured error information including an error code, message, and optional reason. Error codes are defined in the `OpenDIDVCErrorCode` enum, which implements the `OpenDIDVCErrorCodeInterface`.

### Declaration

```java
public class OpenDIDVCException extends Exception {
    public OpenDIDVCException(OpenDIDVCErrorCodeInterface errorEnum);
    public OpenDIDVCException(OpenDIDVCErrorCodeInterface errorEnum, String errorReason);
    public OpenDIDVCException(OpenDIDVCErrorCodeInterface errorEnum, Throwable cause);
    public OpenDIDVCException(OpenDIDVCErrorCodeInterface errorEnum, String errorReason, Throwable cause);
    public OpenDIDVCException(String errorCode, String errorMsg);
    public OpenDIDVCException(String errorCode, String errorMsg, String errorReason);
}
```

### Property

| Name        | Type   | Description                            | **M/O** | **Note**                                      |
| ----------- | ------ | -------------------------------------- | ------- | --------------------------------------------- |
| errorCode   | String | Error code                             | M       | Error code (e.g., "SSDKOVC01000")               |
| errorMsg    | String | Error message                          | M       | Human-readable description of the error        |
| errorReason | String | Additional error reason/details        | O       | More specific reason for the error             |

### Error Code Format

The error code is composed of a prefix, category, and detail code:

> **Format:** `{prefix}{category}{detail}` (e.g., `SSDKOVC01000`)

| Component | Description                          | Example  |
| --------- | ------------------------------------ | -------- |
| prefix    | Module identifier                    | `SSDKOVC`  |
| category  | 2-digit category code                | `01`     |
| detail    | 3-digit numeric detail code          | `000`    |

<div style="page-break-after: always;"></div>

# Error Code

## 1. OpenDID VC SDK

### 1.1. VP/VC Verification (01xxx)

Errors related to structural validation and end-to-end verification of a Verifiable Presentation (`OpenDIDVCVerifier`).

| Error Code   | Error Message                                                    | Description                                                   | Action Required                                              |
| ------------ | ------------------------------------------------------------------ | --------------------------------------------------------------- | --------------------------------------------------------------- |
| SSDKOVC01000 | VP verification failed                                            | VP structural validation failed prior to signature verification. | Check the errors listed in the reason field against `OpenDIDVCValidator` requirements. |
| SSDKOVC01001 | VP proof challenge (nonce) does not match the expected value       | The `challenge` in the VP proof does not match the expected nonce. | Verify the nonce issued to the holder matches the one bound into the VP proof. |
| SSDKOVC01002 | VP proof domain is missing or does not match the expected value    | The `domain` in the VP proof is missing or does not match the expected clientId/redirect_uri. | Ensure the VP proof's `domain` is set and matches the verifier's expected value. |
| SSDKOVC01003 | Proof is required on the VC or VP                                  | The VC or VP is missing its `proof` field.                     | Ensure the credential/presentation includes a `proof` before verification. |
| SSDKOVC01004 | Proof signature verification failed                                | The cryptographic signature on a VC or VP proof did not verify. | Check that the correct issuer/holder public key was supplied and that the credential has not been tampered with. |
| SSDKOVC01005 | Unknown document type for canonicalization                        | Canonicalization was attempted on an object that is neither `VerifiableCredential` nor `VerifiablePresentation`. | Ensure only `VerifiableCredential`/`VerifiablePresentation` instances are passed for proof verification. |
| SSDKOVC01006 | Failed to create canonical message for signature verification      | JSON canonicalization of the document failed.                  | Verify the document is well-formed and serializable; check the reason/cause for details. |

### 1.2. Proof / Signature Verification (02xxx)

Errors related to resolving and executing a `ProofVerifier` for a given proof type (`ProofVerifierFactory`, `Secp256r1Verifier`).

| Error Code   | Error Message                            | Description                                                   | Action Required                                              |
| ------------ | ------------------------------------------- | --------------------------------------------------------------- | --------------------------------------------------------------- |
| SSDKOVC02000 | Unsupported proof type                     | No `ProofVerifier` is registered for the given proof `type`.   | Use a supported proof type (e.g., `Secp256r1Signature2018`) or register a custom verifier via `ProofVerifierFactory.registerVerifier`. |
| SSDKOVC02001 | Proof type cannot be null or empty         | The proof `type` field was null or empty.                      | Ensure the proof structure includes a non-empty `type` value.  |
| SSDKOVC02002 | Failed to create a proof verifier for the given proof type | Verifier instantiation threw an exception.     | Check the reason/cause for the underlying failure (e.g., invalid key for the requested algorithm). |
| SSDKOVC02003 | Message to verify cannot be null or empty  | The canonical message passed to the verifier was null or empty. | Ensure a non-empty message is supplied to `ProofVerifier.verify()`. |
| SSDKOVC02004 | Signature value cannot be null or empty    | The `proofValue` (signature) was null, empty, or the wrong length. | Ensure the proof's `proofValue` is present and correctly formatted. |
| SSDKOVC02005 | Failed to decode signature value           | The signature value could not be decoded (invalid multibase/Base64/Base64URL/Base58/hex). | Verify the `proofValue` encoding matches one of the supported formats. |
| SSDKOVC02006 | Cryptographic signature verification failed | The ECDSA signature check did not succeed, or an error occurred during verification. | Verify the signature was produced with the matching private key and has not been altered. |

### 1.3. Cryptographic / Key Operations (03xxx)

Errors related to public key handling and low-level cryptographic operations (`Secp256r1Verifier`, `EcdsaSignatureVerifier`).

| Error Code   | Error Message                              | Description                                                   | Action Required                                              |
| ------------ | --------------------------------------------- | --------------------------------------------------------------- | --------------------------------------------------------------- |
| SSDKOVC03000 | Invalid or unsupported public key            | The supplied public key is not an `ECPublicKey`, is null, or has an invalid length for the curve. | Supply a valid EC public key on the expected curve (e.g., secp256r1, 33-byte compressed form). |
| SSDKOVC03001 | Failed to compress or decompress the EC public key | Compressing or decompressing the EC point failed.       | Verify the public key bytes are a valid compressed/uncompressed EC point for the curve in use. |
| SSDKOVC03002 | Failed to hash data                          | SHA-256 hashing of the input data failed.                       | Ensure a security provider supporting SHA-256 is available on the classpath. |
| SSDKOVC03003 | Unsupported or missing elliptic curve        | The requested curve is null, unrecognized, or is an EdDSA curve not supported by the ECDSA verifier. | Use a supported curve (currently `SECP256R1`); EdDSA curves require a dedicated verifier implementation. |
| SSDKOVC03004 | Cryptographic algorithm not available        | The JCE `Signature`/`KeyFactory` algorithm could not be obtained. | Ensure the BouncyCastle provider is registered (`Security.addProvider(new BouncyCastleProvider())`) and available on the classpath. |

### 1.4. Data / Utility (04xxx)

Errors related to date-time and JSON utility helpers (`DateTimeUtils`, `JsonUtils`).

| Error Code   | Error Message                          | Description                                                   | Action Required                                              |
| ------------ | ----------------------------------------- | --------------------------------------------------------------- | --------------------------------------------------------------- |
| SSDKOVC04000 | Date-time string cannot be null or empty | A null or empty string was passed to `DateTimeUtils.parseToInstant`. | Ensure `validFrom`/`validUntil`/`issuanceDate` fields are populated before parsing. |
| SSDKOVC04001 | Failed to parse date-time string         | The date-time string is not a valid ISO-8601 value.             | Ensure timestamps are formatted as ISO-8601 (e.g., `2026-07-21T00:00:00Z`). |
| SSDKOVC04002 | JSON string cannot be null or empty      | A null or empty string was passed to `JsonUtils.parseToMap`.    | Ensure a non-empty JSON string is supplied.                     |
| SSDKOVC04003 | Failed to parse JSON                     | The JSON string could not be parsed.                            | Verify the JSON is well-formed; check the reason/cause for the underlying parser error. |
| SSDKOVC04004 | Failed to convert object to JSON         | Serialization of an object to a JSON string failed.             | Verify the object graph is serializable by Jackson; check the reason/cause for details. |

### 1.5. General (99xxx)

General errors not specific to any particular category.

| Error Code   | Error Message             | Description                                                   | Action Required                                              |
| ------------ | ------------------------- | --------------------------------------------------------------- | --------------------------------------------------------------- |
| SSDKOVC99000 | Invalid parameter         | A general parameter validation error occurred.                  | Review the parameter value and format.                          |
| SSDKOVC99001 | Parameter cannot be null  | A required parameter was passed as null.                        | Ensure all required parameters are non-null.                    |
| SSDKOVC99999 | Unexpected error occurred | An unexpected error occurred within the SDK.                    | Review the cause exception and stack trace for diagnostic details. |
