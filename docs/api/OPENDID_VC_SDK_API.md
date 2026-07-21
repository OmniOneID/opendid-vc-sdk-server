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

OpenDID VC SDK API
==

- Subject: OpenDID VC SDK API
- Author: OpenSource Development Team
- Date: 2026-07-21
- Version: v1.0.0

| Version | Date       | History          |
|---------|------------| ----------------- |
| v1.0.0  | 2026-07-21 | Initial version   |

<div style="page-break-after: always;"></div>

# Table of Contents

- [1. OpenDIDVCValidator API](#1-opendidvcvalidator-api)
  - [1.1. OpenDIDVCValidator Class](#11-opendidvcvalidator-class)
  - [1.2. validateVerifiablePresentation](#12-validateverifiablepresentation)
  - [1.3. validateVerifiableCredential](#13-validateverifiablecredential)
  - [1.4. ValidationResult](#14-validationresult)
- [2. OpenDIDVCVerifier API](#2-opendidvcverifier-api)
  - [2.1. OpenDIDVCVerifier Class](#21-opendidvcverifier-class)
  - [2.2. verify](#22-verify)
  - [2.3. VerificationResult](#23-verificationresult)
- [3. Proof Verification](#3-proof-verification)
  - [3.1. ProofVerifier Interface](#31-proofverifier-interface)
  - [3.2. ProofVerifierFactory](#32-proofverifierfactory)
  - [3.3. Secp256r1Verifier](#33-secp256r1verifier)
  - [3.4. CurveType](#34-curvetype)
- [4. Data Models](#4-data-models)
  - [4.1. VerifiableCredential](#41-verifiablecredential)
  - [4.2. VerifiablePresentation](#42-verifiablepresentation)
  - [4.3. Proof](#43-proof)
  - [4.4. Issuer](#44-issuer)
  - [4.5. CredentialSubject](#45-credentialsubject)
  - [4.6. Claim](#46-claim)
  - [4.7. CredentialSchema](#47-credentialschema)
  - [4.8. Evidence](#48-evidence)
- [5. Utility API](#5-utility-api)
  - [5.1. DateTimeUtils](#51-datetimeutils)
  - [5.2. JsonUtils](#52-jsonutils)
- [6. Error Handling](#6-error-handling)
  - [6.1. OpenDIDVCException](#61-opendidvcexception)
  - [6.2. OpenDIDVCErrorCode](#62-opendidvcerrorcode)

<div style="page-break-after: always;"></div>

# 1. OpenDIDVCValidator API

## 1.1. OpenDIDVCValidator Class

### Description

`OpenDIDVCValidator` performs structural (schema-level) validation of Verifiable Credential and Verifiable Presentation objects. It does not perform any cryptographic verification.

### Declaration

```java
public class OpenDIDVCValidator {
    public ValidationResult validateVerifiablePresentation(VerifiablePresentation vp);
    public ValidationResult validateVerifiableCredential(VerifiableCredential vc);
}
```

<div style="page-break-after: always;"></div>

## 1.2. validateVerifiablePresentation

### Description

Validates the structure of a `VerifiablePresentation`: required `@context`/`type`, `id`, `holder`, `verifierNonce`, the embedded `VerifiableCredential` list (each validated recursively), and `proof`.

### Declaration

```java
public ValidationResult validateVerifiablePresentation(VerifiablePresentation vp);
```

### Parameters

| Parameter | Type                  | Description                          | **M/O** |
| --------- | --------------------- | ------------------------------------- | ------- |
| vp        | VerifiablePresentation | The Verifiable Presentation to validate | M       |

### Returns

| Type             | Description                                    |
| ---------------- | ----------------------------------------------- |
| ValidationResult | Validation status, error list, and metadata     |

## 1.3. validateVerifiableCredential

### Description

Validates the structure of a `VerifiableCredential`: required `@context`/`type`, `id`, `issuer`, `credentialSubject`, and `proof`. Also records `validFrom`/`validUntil` validity as metadata (not treated as a hard error, to allow inspection of expired credentials).

### Declaration

```java
public ValidationResult validateVerifiableCredential(VerifiableCredential vc);
```

### Parameters

| Parameter | Type                | Description                        | **M/O** |
| --------- | ------------------- | ------------------------------------ | ------- |
| vc        | VerifiableCredential | The Verifiable Credential to validate | M       |

### Returns

| Type             | Description                                |
| ---------------- | -------------------------------------------- |
| ValidationResult | Validation status, error list, and metadata |

<div style="page-break-after: always;"></div>

## 1.4. ValidationResult

### Description

Holds the outcome of a structural validation call.

### Declaration

```java
public static class ValidationResult {
    public boolean isValid();
    public List<String> getErrors();
    public Map<String, Object> getMetadata();
    public boolean hasErrors();
}
```

### Properties

| Name     | Type                | Description                                                                                       |
| -------- | ------------------- | --------------------------------------------------------------------------------------------------- |
| valid    | boolean             | `true` if no validation errors were found                                                          |
| errors   | List\<String\>      | Human-readable validation failure messages                                                         |
| metadata | Map\<String, Object\> | Extracted metadata such as `holder`, `credentialCount`, `issuerId`, `subjectId`, `claimCount`, `proofType`, `isTimeValid` |

<div style="page-break-after: always;"></div>

# 2. OpenDIDVCVerifier API

## 2.1. OpenDIDVCVerifier Class

### Description

`OpenDIDVCVerifier` performs both structural validation and cryptographic signature verification of a Verifiable Presentation and its embedded Verifiable Credentials.

### Declaration

```java
public class OpenDIDVCVerifier {
    public OpenDIDVCVerifier(PublicKey holderPublicKey, PublicKey issuerPublicKey);
    public VerificationResult verify(VerifiablePresentation vp, String expectedNonce, String expectedDomain) throws OpenDIDVCException;
}
```

### Constructor Parameters

| Parameter        | Type      | Description                                     | **M/O** |
| ---------------- | --------- | ------------------------------------------------ | ------- |
| holderPublicKey  | PublicKey | Holder's public key, used for VP proof verification | M       |
| issuerPublicKey  | PublicKey | Issuer's public key, used for VC proof verification | M       |

**Throws:** `IllegalArgumentException` - If either public key is `null`

<div style="page-break-after: always;"></div>

## 2.2. verify

### Description

Runs the full VP verification pipeline in order:
1. Structural validation of the VP (delegates to `OpenDIDVCValidator`)
2. VP proof `challenge` match against `expectedNonce` (if provided)
3. VP proof `domain` match against `expectedDomain` (if provided)
4. VP proof signature verification using the holder's public key
5. Each embedded VC's proof signature verification using the issuer's public key

### Declaration

```java
public VerificationResult verify(VerifiablePresentation vp, String expectedNonce, String expectedDomain) throws OpenDIDVCException;
```

### Parameters

| Parameter      | Type                   | Description                                             | **M/O** |
| -------------- | ---------------------- | -------------------------------------------------------- | ------- |
| vp             | VerifiablePresentation | The Verifiable Presentation to verify                    | M       |
| expectedNonce  | String                 | The expected nonce (verifier-issued challenge)           | O       |
| expectedDomain | String                 | The expected domain (verifier's clientId / redirect_uri) | O       |

### Returns

| Type               | Description                                     |
| ------------------ | -------------------------------------------------- |
| VerificationResult | Verification status (`true`) and step-by-step details |

### Throws

| Exception          | Description                                                                                        |
| ------------------ | ---------------------------------------------------------------------------------------------------- |
| OpenDIDVCException | Thrown when structural validation fails, nonce/domain mismatch occurs, or any signature verification fails |

<div style="page-break-after: always;"></div>

## 2.3. VerificationResult

### Description

Holds the outcome of a `verify()` call.

### Declaration

```java
public static class VerificationResult {
    public boolean isValid();
    public Map<String, Object> getDetails();
}
```

### Properties

| Name    | Type                  | Description                                                                                          |
| ------- | --------------------- | ------------------------------------------------------------------------------------------------------- |
| valid   | boolean               | `true` if verification completed successfully                                                          |
| details | Map\<String, Object\> | Step results: `structureValid`, `nonceMatched`, `domainMatched`, `vpSignatureValid`, `vcSignatureValid`, `verifiedVcCount` |

<div style="page-break-after: always;"></div>

# 3. Proof Verification

## 3.1. ProofVerifier Interface

### Description

Common interface for cryptographic proof (signature) verification, implemented per signature algorithm/curve.

### Declaration

```java
public interface ProofVerifier {
    boolean verify(byte[] message, String signatureValue) throws OpenDIDVCException;
}
```

### Method

#### verify

| Parameter      | Type   | Description                                        | **M/O** |
| -------------- | ------ | --------------------------------------------------- | ------- |
| message        | byte[] | The original (canonicalized) message that was signed | M       |
| signatureValue | String | The encoded signature value (multibase/Base64/Base64URL) | M       |

**Returns:** `boolean` - `true` if the signature is valid

**Throws:** `OpenDIDVCException` - If verification cannot be completed (e.g., decoding failure)

<div style="page-break-after: always;"></div>

## 3.2. ProofVerifierFactory

### Description

Factory that resolves the appropriate `ProofVerifier` implementation based on the proof `type` string found in a VC/VP proof. Uses a registry pattern so new signature algorithms/curves can be added at runtime.

### Declaration

```java
public class ProofVerifierFactory {
    public static void registerVerifier(String proofType, VerifierConstructor verifierConstructor);
    public static ProofVerifier createVerifier(String proofType, PublicKey publicKey) throws OpenDIDVCException;
    public static boolean isSupported(String proofType);
    public static String getSupportedTypes();
    public static boolean unregisterVerifier(String proofType);
}
```

### Methods

#### createVerifier

| Parameter | Type      | Description                                       | **M/O** |
| --------- | --------- | --------------------------------------------------- | ------- |
| proofType | String    | The proof type identifier (e.g., `Secp256r1Signature2018`) | M       |
| publicKey | PublicKey | The public key to use for verification              | M       |

**Returns:** `ProofVerifier` - A verifier instance for the given proof type

**Throws:** `OpenDIDVCException` - If the proof type is unsupported or verifier creation fails

#### registerVerifier

Registers a new proof verifier for a specific proof type, enabling extensibility for additional signature algorithms.

| Parameter          | Type               | Description                                        | **M/O** |
| ------------------ | ------------------ | ----------------------------------------------------- | ------- |
| proofType          | String             | The proof type to register                            | M       |
| verifierConstructor | VerifierConstructor | Function that creates a `ProofVerifier` from a `PublicKey` | M       |

**Built-in registration:** `Secp256r1Signature2018` → `Secp256r1Verifier`

<div style="page-break-after: always;"></div>

## 3.3. Secp256r1Verifier

### Description

`ProofVerifier` implementation for `Secp256r1Signature2018` (ECDSA with the NIST P-256 / secp256r1 curve and SHA-256). Supports compact signatures (65 bytes: 1-byte recovery ID + 64-byte R\|S) and compressed EC public keys (33 bytes).

### Declaration

```java
public class Secp256r1Verifier implements ProofVerifier {
    public Secp256r1Verifier(PublicKey publicKey) throws OpenDIDVCException;
    public boolean verify(byte[] message, String signatureValue) throws OpenDIDVCException;
}
```

### Behavior

- Requires the public key to be an `ECPublicKey` on the P-256/secp256r1 curve; otherwise throws `OpenDIDVCException` at construction time.
- Decodes `signatureValue` from multibase (`z`/`m`/`u`/`f`/`b` prefixes), standard Base64, or Base64URL.
- Delegates the actual ECDSA verification to `EcdsaSignatureVerifier`.

<div style="page-break-after: always;"></div>

## 3.4. CurveType

### Description

Enumerates the elliptic curves supported (or planned) for signature verification, with their BouncyCastle curve name, display name, key size, and associated W3C Linked Data proof type identifier.

### Declaration

```java
public enum CurveType {
    SECP256R1, SECP256K1, ED25519;

    public String getBouncyCastleName();
    public String getDisplayName();
    public int getKeySizeInBits();
    public String getProofType();
    public boolean isEdDSA();
    public static CurveType fromProofType(String proofType);
    public static CurveType fromBouncyCastleName(String bouncyCastleName);
}
```

### Values

| Value      | Proof Type                 | Status                                     |
| ---------- | --------------------------- | -------------------------------------------- |
| SECP256R1  | Secp256r1Signature2018      | Implemented (`Secp256r1Verifier`)            |
| SECP256K1  | Secp256k1Signature2018      | Defined, verifier not yet implemented        |
| ED25519    | Ed25519Signature2018        | Defined, verifier not yet implemented        |

<div style="page-break-after: always;"></div>

# 4. Data Models

## 4.1. VerifiableCredential

### Description

Represents a W3C Verifiable Credential in OpenDID format. Serialized with `@JsonInclude(NON_NULL)`.

### Declaration

```java
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class VerifiableCredential {
    @JsonProperty("@context")        private List<String> context;
    @JsonProperty("id")               private String id;
    @JsonProperty("type")             private List<String> type;
    @JsonProperty("issuer")           private Issuer issuer;
    @JsonProperty("issuanceDate")     private String issuanceDate;
    @JsonProperty("validFrom")        private String validFrom;
    @JsonProperty("validUntil")       private String validUntil;
    @JsonProperty("credentialSchema") private CredentialSchema credentialSchema;
    @JsonProperty("credentialSubject") private CredentialSubject credentialSubject;
    @JsonProperty("evidence")         private List<Evidence> evidence;
    @JsonProperty("encoding")         private String encoding;
    @JsonProperty("formatVersion")    private String formatVersion;
    @JsonProperty("language")         private String language;
    @JsonProperty("proof")            private Proof proof;
}
```

### Properties

| Name              | Type                | Description                                    | **M/O** |
| ----------------- | ------------------- | ------------------------------------------------- | ------- |
| context            | List\<String\>      | JSON-LD `@context`                                | M       |
| id                 | String              | Credential identifier (UUID)                      | M       |
| type               | List\<String\>      | Credential types (must include `VerifiableCredential`) | M   |
| issuer             | Issuer              | Issuer information                                | M       |
| issuanceDate       | String              | Issuance timestamp (ISO 8601)                     | O       |
| validFrom          | String              | Validity start timestamp (ISO 8601)               | O       |
| validUntil         | String              | Validity end timestamp (ISO 8601)                 | O       |
| credentialSchema   | CredentialSchema    | Credential schema reference                       | O       |
| credentialSubject  | CredentialSubject   | Subject of the credential                         | M       |
| evidence           | List\<Evidence\>    | Evidence for credential issuance                  | O       |
| encoding           | String              | Encoding (e.g., `UTF-8`)                          | O       |
| formatVersion      | String              | Format version (e.g., `1.0`)                      | O       |
| language           | String              | Language code (e.g., `ko`)                        | O       |
| proof              | Proof               | Cryptographic proof (issuer's signature)          | M       |

<div style="page-break-after: always;"></div>

## 4.2. VerifiablePresentation

### Description

Represents a W3C Verifiable Presentation in OpenDID format.

### Declaration

```java
@Data
@Builder
public class VerifiablePresentation {
    @JsonProperty("@context")            private List<String> context;
    @JsonProperty("id")                  private String id;
    @JsonProperty("type")                private List<String> type;
    @JsonProperty("holder")              private String holder;
    @JsonProperty("validFrom")           private String validFrom;
    @JsonProperty("validUntil")          private String validUntil;
    @JsonProperty("verifierNonce")       private String verifierNonce;
    @JsonProperty("verifiableCredential") private List<VerifiableCredential> verifiableCredential;
    @JsonProperty("proof")               private Proof proof;
}
```

### Properties

| Name                  | Type                        | Description                                     | **M/O** |
| --------------------- | --------------------------- | -------------------------------------------------- | ------- |
| context                | List\<String\>              | JSON-LD `@context`                                 | M       |
| id                     | String                      | Presentation identifier                            | M       |
| type                   | List\<String\>              | Presentation types (must include `VerifiablePresentation`) | M |
| holder                 | String                      | DID of the presentation holder                     | M       |
| validFrom              | String                      | Validity start timestamp (ISO 8601)                | O       |
| validUntil             | String                      | Validity end timestamp (ISO 8601)                  | O       |
| verifierNonce          | String                      | Verifier-issued nonce bound into the proof `challenge` | M   |
| verifiableCredential   | List\<VerifiableCredential\> | Embedded Verifiable Credentials                    | M       |
| proof                  | Proof                       | Cryptographic proof (holder's signature)           | M       |

## 4.3. Proof

### Description

Represents a Linked Data Proof attached to a VC or VP.

### Declaration

```java
@Data
@Builder
public class Proof {
    @JsonProperty("type")               private String type;
    @JsonProperty("created")            private String created;
    @JsonProperty("verificationMethod") private String verificationMethod;
    @JsonProperty("proofPurpose")       private String proofPurpose;
    @JsonProperty("proofValue")         private String proofValue;
    @JsonProperty("domain")             private String domain;
    @JsonProperty("challenge")          private String challenge;
}
```

### Properties

| Name               | Type   | Description                                                      | **M/O** |
| ------------------ | ------ | ------------------------------------------------------------------ | ------- |
| type                | String | Proof type identifier (e.g., `Secp256r1Signature2018`)            | M       |
| created             | String | Proof creation timestamp (ISO 8601)                                | O       |
| verificationMethod  | String | DID URL identifying the key used to create the proof              | M       |
| proofPurpose        | String | Purpose of the proof (e.g., `assertionMethod`, `authentication`)   | O       |
| proofValue          | String | The encoded signature value                                       | M       |
| domain              | String | Bound domain (clientId / redirect_uri) for presentation binding    | O       |
| challenge           | String | Bound nonce for presentation binding (replay protection)          | O       |

<div style="page-break-after: always;"></div>

## 4.4. Issuer

### Description

Represents the issuer of a Verifiable Credential.

### Declaration

```java
@Data
@Builder
public class Issuer {
    @JsonProperty("id")   private String id;
    @JsonProperty("name") private String name;
}
```

### Properties

| Name | Type   | Description         | **M/O** |
| ---- | ------ | -------------------- | ------- |
| id   | String | Issuer's DID          | M       |
| name | String | Issuer's display name | O       |

## 4.5. CredentialSubject

### Description

Represents the subject of a Verifiable Credential and the claims asserted about it.

### Declaration

```java
@Data
@Builder
public class CredentialSubject {
    @JsonProperty("id")     private String id;
    @JsonProperty("claims") private List<Claim> claims;
}
```

### Properties

| Name   | Type          | Description                     | **M/O** |
| ------ | ------------- | -------------------------------- | ------- |
| id     | String        | Subject's DID                    | M       |
| claims | List\<Claim\> | Claims asserted about the subject | M       |

## 4.6. Claim

### Description

Represents a single claim within a `CredentialSubject`.

### Declaration

```java
@Data
@Builder
public class Claim {
    @JsonProperty("code")      private String code;
    @JsonProperty("caption")   private String caption;
    @JsonProperty("type")      private String type;
    @JsonProperty("format")    private String format;
    @JsonProperty("hideValue") private Boolean hideValue;
    @JsonProperty("value")     private String value;
}
```

### Properties

| Name      | Type    | Description                                      | **M/O** |
| --------- | ------- | -------------------------------------------------- | ------- |
| code      | String  | Claim code/identifier                              | M       |
| caption   | String  | Human-readable label for the claim                 | O       |
| type      | String  | Claim data type (e.g., `text`, `image`)            | O       |
| format    | String  | Display format hint                                | O       |
| hideValue | Boolean | Whether the value should be masked when displayed  | O       |
| value     | String  | The claim value                                    | M       |

<div style="page-break-after: always;"></div>

## 4.7. CredentialSchema

### Description

References the schema definition used to validate a credential.

### Declaration

```java
@Data
@Builder
public class CredentialSchema {
    @JsonProperty("id")   private String id;
    @JsonProperty("type") private String type;
}
```

### Properties

| Name | Type   | Description             | **M/O** |
| ---- | ------ | ------------------------ | ------- |
| id   | String | Schema URI                | M       |
| type | String | Schema type identifier    | M       |

## 4.8. Evidence

### Description

Represents evidence supporting the issuance of a credential.

### Declaration

```java
@Data
@Builder
public class Evidence {
    @JsonProperty("type")             private String type;
    @JsonProperty("verifier")         private String verifier;
    @JsonProperty("evidenceDocument") private String evidenceDocument;
    @JsonProperty("subjectPresence")  private String subjectPresence;
    @JsonProperty("documentPresence") private String documentPresence;
}
```

### Properties

| Name              | Type   | Description                                      | **M/O** |
| ----------------- | ------ | --------------------------------------------------- | ------- |
| type               | String | Evidence type                                      | M       |
| verifier           | String | Identifier of the entity that performed verification | O    |
| evidenceDocument   | String | Type of document used as evidence                  | O       |
| subjectPresence    | String | Whether the subject was physically present         | O       |
| documentPresence   | String | Whether the document was physically present        | O       |

<div style="page-break-after: always;"></div>

# 5. Utility API

## 5.1. DateTimeUtils

### Description

Utility methods for parsing and evaluating ISO-8601 timestamps used in VC/VP `validFrom`/`validUntil` fields.

### Declaration

```java
public class DateTimeUtils {
    public static Instant parseToInstant(String dateTimeString) throws OpenDIDVCException;
    public static boolean isCurrentlyValid(Instant validFrom, Instant validUntil);
    public static boolean isCurrentlyValid(String validFromString, String validUntilString) throws OpenDIDVCException;
    public static boolean isPast(Instant dateTime);
    public static boolean isFuture(Instant dateTime);
    public static String formatToIso(Instant instant);
}
```

### Methods

| Method              | Description                                                        |
| ------------------- | --------------------------------------------------------------------- |
| parseToInstant       | Parses an ISO-8601 string into an `Instant`; throws `OpenDIDVCException` on parse failure |
| isCurrentlyValid     | Returns `true` if the current time falls within `[validFrom, validUntil]` |
| isPast               | Returns `true` if the given `Instant` is before the current time      |
| isFuture             | Returns `true` if the given `Instant` is after the current time       |
| formatToIso          | Formats an `Instant` as an ISO-8601 string                            |

<div style="page-break-after: always;"></div>

## 5.2. JsonUtils

### Description

General-purpose JSON helper methods used internally for canonicalization and structural inspection.

### Declaration

```java
public class JsonUtils {
    public static Map<String, Object> parseToMap(String json) throws OpenDIDVCException;
    public static String toJson(Object obj) throws OpenDIDVCException;
    public static boolean isValidJson(String json);
    public static Object getNestedValue(Map<String, Object> map, String path);
    public static String getNestedString(Map<String, Object> map, String path);
}
```

### Methods

| Method            | Description                                                             |
| ----------------- | -------------------------------------------------------------------------- |
| parseToMap         | Parses a JSON string into a `Map<String, Object>`                         |
| toJson             | Serializes an object to a JSON string                                     |
| isValidJson        | Returns `true` if the given string is syntactically valid JSON            |
| getNestedValue     | Retrieves a nested value from a map using a dot-delimited path             |
| getNestedString    | Retrieves a nested value from a map as a `String` using a dot-delimited path |

<div style="page-break-after: always;"></div>

# 6. Error Handling

## 6.1. OpenDIDVCException

### Description

The base checked exception for the OpenDID VC SDK. Thrown when any VC/VP operation (structural validation, signature verification, canonicalization) fails. Carries a structured error code, message, and optional reason. For the full error code reference, see [OpenDIDVCSDKError.md](OpenDIDVCSDKError.md).

### Declaration

```java
public class OpenDIDVCException extends Exception {
    public OpenDIDVCException(OpenDIDVCErrorCodeInterface errorEnum);
    public OpenDIDVCException(OpenDIDVCErrorCodeInterface errorEnum, String errorReason);
    public OpenDIDVCException(OpenDIDVCErrorCodeInterface errorEnum, Throwable cause);
    public OpenDIDVCException(OpenDIDVCErrorCodeInterface errorEnum, String errorReason, Throwable cause);
    public OpenDIDVCException(String errorCode, String errorMsg);
    public OpenDIDVCException(String errorCode, String errorMsg, String errorReason);

    public String getErrorCode();
    public String getErrorMsg();
    public String getErrorReason();
}
```

### Properties

| Name        | Type   | Description                      |
| ----------- | ------ | ----------------------------------- |
| errorCode   | String | Error code (e.g., `SSDKOVC01000`)  |
| errorMsg    | String | Error message from the error code |
| errorReason | String | Additional error reason/details (nullable) |

<div style="page-break-after: always;"></div>

## 6.2. OpenDIDVCErrorCode

### Description

Enum implementing `OpenDIDVCErrorCodeInterface` that defines all error codes for the OpenDID VC SDK. Error codes follow the format `SSDKOVC` + 2-digit category + 3-digit detail (e.g., `SSDKOVC01000`). See [OpenDIDVCSDKError.md](OpenDIDVCSDKError.md) for the complete list of codes, messages, and recommended actions.

### Declaration

```java
public enum OpenDIDVCErrorCode implements OpenDIDVCErrorCodeInterface {
    // ... see OpenDIDVCSDKError.md for the full list
    ;

    public String getCode();
    public String getMsg();
    public static OpenDIDVCErrorCode getByCode(String code) throws OpenDIDVCException;
}
```

### Categories

| Category | Code Range | Description                                |
| -------- | ---------- | --------------------------------------------- |
| VP/VC Verification            | SSDKOVC01xxx | Errors from `OpenDIDVCVerifier`            |
| Proof / Signature Verification | SSDKOVC02xxx | Errors from `ProofVerifierFactory`/`Secp256r1Verifier` |
| Cryptographic / Key Operations | SSDKOVC03xxx | Errors from key/curve operations           |
| Data / Utility                 | SSDKOVC04xxx | Errors from `DateTimeUtils`/`JsonUtils`    |
| General                        | SSDKOVC99xxx | General errors                              |
