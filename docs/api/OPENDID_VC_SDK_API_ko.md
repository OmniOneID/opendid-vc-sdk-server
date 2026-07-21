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

- 주제: OpenDID VC SDK API
- 작성: 오픈소스개발팀
- 일자: 2026-07-21
- 버전: v1.0.0

| 버전     | 일자         | 변경 내용   |
|--------|------------| ---------- |
| v1.0.0 | 2026-07-21 | 초안 작성  |

<div style="page-break-after: always;"></div>

# 목차

- [1. OpenDIDVCValidator API](#1-opendidvcvalidator-api)
  - [1.1. OpenDIDVCValidator 클래스](#11-opendidvcvalidator-클래스)
  - [1.2. validateVerifiablePresentation](#12-validateverifiablepresentation)
  - [1.3. validateVerifiableCredential](#13-validateverifiablecredential)
  - [1.4. ValidationResult](#14-validationresult)
- [2. OpenDIDVCVerifier API](#2-opendidvcverifier-api)
  - [2.1. OpenDIDVCVerifier 클래스](#21-opendidvcverifier-클래스)
  - [2.2. verify](#22-verify)
  - [2.3. VerificationResult](#23-verificationresult)
- [3. Proof 검증](#3-proof-검증)
  - [3.1. ProofVerifier 인터페이스](#31-proofverifier-인터페이스)
  - [3.2. ProofVerifierFactory](#32-proofverifierfactory)
  - [3.3. Secp256r1Verifier](#33-secp256r1verifier)
  - [3.4. CurveType](#34-curvetype)
- [4. 데이터 모델](#4-데이터-모델)
  - [4.1. VerifiableCredential](#41-verifiablecredential)
  - [4.2. VerifiablePresentation](#42-verifiablepresentation)
  - [4.3. Proof](#43-proof)
  - [4.4. Issuer](#44-issuer)
  - [4.5. CredentialSubject](#45-credentialsubject)
  - [4.6. Claim](#46-claim)
  - [4.7. CredentialSchema](#47-credentialschema)
  - [4.8. Evidence](#48-evidence)
- [5. 유틸리티 API](#5-유틸리티-api)
  - [5.1. DateTimeUtils](#51-datetimeutils)
  - [5.2. JsonUtils](#52-jsonutils)
- [6. 에러 처리](#6-에러-처리)
  - [6.1. OpenDIDVCException](#61-opendidvcexception)
  - [6.2. OpenDIDVCErrorCode](#62-opendidvcerrorcode)

<div style="page-break-after: always;"></div>

# 1. OpenDIDVCValidator API

## 1.1. OpenDIDVCValidator 클래스

### 설명

`OpenDIDVCValidator`는 암호학적 검증 없이 Verifiable Credential과 Verifiable Presentation 객체의 구조(스키마 수준)를 검증한다.

### 선언

```java
public class OpenDIDVCValidator {
    public ValidationResult validateVerifiablePresentation(VerifiablePresentation vp);
    public ValidationResult validateVerifiableCredential(VerifiableCredential vc);
}
```

<div style="page-break-after: always;"></div>

## 1.2. validateVerifiablePresentation

### 설명

`VerifiablePresentation`의 구조를 검증한다: 필수 `@context`/`type`, `id`, `holder`, `verifierNonce`, 내부에 포함된 `VerifiableCredential` 목록(각각 재귀적으로 검증), `proof`.

### 선언

```java
public ValidationResult validateVerifiablePresentation(VerifiablePresentation vp);
```

### 파라미터

| 파라미터 | 타입                    | 설명                       | **M/O** |
| -------- | ----------------------- | --------------------------- | ------- |
| vp       | VerifiablePresentation  | 검증할 Verifiable Presentation | M       |

### 반환값

| 타입             | 설명                                    |
| ---------------- | ---------------------------------------- |
| ValidationResult | 검증 상태, 에러 목록, 메타데이터        |

## 1.3. validateVerifiableCredential

### 설명

`VerifiableCredential`의 구조를 검증한다: 필수 `@context`/`type`, `id`, `issuer`, `credentialSubject`, `proof`. `validFrom`/`validUntil` 유효 여부도 메타데이터로 기록한다(만료된 자격증명 확인이 가능하도록 에러로는 처리하지 않음).

### 선언

```java
public ValidationResult validateVerifiableCredential(VerifiableCredential vc);
```

### 파라미터

| 파라미터 | 타입                 | 설명                       | **M/O** |
| -------- | -------------------- | --------------------------- | ------- |
| vc       | VerifiableCredential | 검증할 Verifiable Credential | M       |

### 반환값

| 타입             | 설명                              |
| ---------------- | ----------------------------------- |
| ValidationResult | 검증 상태, 에러 목록, 메타데이터  |

<div style="page-break-after: always;"></div>

## 1.4. ValidationResult

### 설명

구조 검증 호출 결과를 보유하는 객체이다.

### 선언

```java
public static class ValidationResult {
    public boolean isValid();
    public List<String> getErrors();
    public Map<String, Object> getMetadata();
    public boolean hasErrors();
}
```

### 속성

| 이름     | 타입                  | 설명                                                                                       |
| -------- | --------------------- | -------------------------------------------------------------------------------------------- |
| valid    | boolean               | 검증 에러가 없으면 `true`                                                                    |
| errors   | List\<String\>        | 사람이 읽을 수 있는 검증 실패 메시지 목록                                                    |
| metadata | Map\<String, Object\> | 추출된 메타데이터 (예: `holder`, `credentialCount`, `issuerId`, `subjectId`, `claimCount`, `proofType`, `isTimeValid`) |

<div style="page-break-after: always;"></div>

# 2. OpenDIDVCVerifier API

## 2.1. OpenDIDVCVerifier 클래스

### 설명

`OpenDIDVCVerifier`는 Verifiable Presentation과 그 안에 포함된 Verifiable Credential들에 대해 구조적 유효성 검증과 암호학적 서명 검증을 함께 수행한다.

### 선언

```java
public class OpenDIDVCVerifier {
    public OpenDIDVCVerifier(PublicKey holderPublicKey, PublicKey issuerPublicKey);
    public VerificationResult verify(VerifiablePresentation vp, String expectedNonce, String expectedDomain) throws OpenDIDVCException;
}
```

### 생성자 파라미터

| 파라미터         | 타입      | 설명                                    | **M/O** |
| ---------------- | --------- | ----------------------------------------- | ------- |
| holderPublicKey  | PublicKey | VP proof 검증에 사용할 holder의 공개키   | M       |
| issuerPublicKey  | PublicKey | VC proof 검증에 사용할 issuer의 공개키   | M       |

**예외:** `IllegalArgumentException` - 공개키 중 하나라도 `null`인 경우

<div style="page-break-after: always;"></div>

## 2.2. verify

### 설명

아래 순서로 VP에 대한 전체 검증 파이프라인을 수행한다:
1. `OpenDIDVCValidator`에 위임한 VP 구조 검증
2. VP proof의 `challenge`가 `expectedNonce`와 일치하는지 확인 (제공된 경우)
3. VP proof의 `domain`이 `expectedDomain`과 일치하는지 확인 (제공된 경우)
4. holder의 공개키를 이용한 VP proof 서명 검증
5. issuer의 공개키를 이용한 각 VC proof 서명 검증

### 선언

```java
public VerificationResult verify(VerifiablePresentation vp, String expectedNonce, String expectedDomain) throws OpenDIDVCException;
```

### 파라미터

| 파라미터        | 타입                    | 설명                                          | **M/O** |
| --------------- | ----------------------- | ----------------------------------------------- | ------- |
| vp              | VerifiablePresentation  | 검증할 Verifiable Presentation                  | M       |
| expectedNonce   | String                  | 기대 nonce (검증자가 발급한 challenge)          | O       |
| expectedDomain  | String                  | 기대 domain (검증자의 clientId / redirect_uri)  | O       |

### 반환값

| 타입               | 설명                                       |
| ------------------ | -------------------------------------------- |
| VerificationResult | 검증 성공 여부(`true`)와 단계별 상세 정보   |

### 예외

| 예외               | 설명                                                                          |
| ------------------ | ------------------------------------------------------------------------------- |
| OpenDIDVCException | 구조 검증 실패, nonce/domain 불일치, 서명 검증 실패 시 발생                     |

<div style="page-break-after: always;"></div>

## 2.3. VerificationResult

### 설명

`verify()` 호출 결과를 보유하는 객체이다.

### 선언

```java
public static class VerificationResult {
    public boolean isValid();
    public Map<String, Object> getDetails();
}
```

### 속성

| 이름    | 타입                  | 설명                                                                                                   |
| ------- | --------------------- | ---------------------------------------------------------------------------------------------------------- |
| valid   | boolean               | 검증이 성공적으로 완료되면 `true`                                                                           |
| details | Map\<String, Object\> | 단계별 결과: `structureValid`, `nonceMatched`, `domainMatched`, `vpSignatureValid`, `vcSignatureValid`, `verifiedVcCount` |

<div style="page-break-after: always;"></div>

# 3. Proof 검증

## 3.1. ProofVerifier 인터페이스

### 설명

암호학적 proof(서명) 검증을 위한 공통 인터페이스이며, 서명 알고리즘/곡선별로 구현된다.

### 선언

```java
public interface ProofVerifier {
    boolean verify(byte[] message, String signatureValue) throws OpenDIDVCException;
}
```

### 메서드

#### verify

| 파라미터        | 타입   | 설명                                              | **M/O** |
| --------------- | ------ | --------------------------------------------------- | ------- |
| message         | byte[] | 서명 대상이었던 원본(canonicalize된) 메시지        | M       |
| signatureValue  | String | 인코딩된 서명 값 (multibase/Base64/Base64URL)      | M       |

**반환값:** `boolean` - 서명이 유효하면 `true`

**예외:** `OpenDIDVCException` - 검증을 완료할 수 없는 경우 (예: 디코딩 실패)

<div style="page-break-after: always;"></div>

## 3.2. ProofVerifierFactory

### 설명

VC/VP의 proof `type` 문자열을 기준으로 적절한 `ProofVerifier` 구현체를 찾아 제공하는 팩토리이다. 레지스트리 패턴을 사용하여 런타임에 새로운 서명 알고리즘/곡선을 추가할 수 있다.

### 선언

```java
public class ProofVerifierFactory {
    public static void registerVerifier(String proofType, VerifierConstructor verifierConstructor);
    public static ProofVerifier createVerifier(String proofType, PublicKey publicKey) throws OpenDIDVCException;
    public static boolean isSupported(String proofType);
    public static String getSupportedTypes();
    public static boolean unregisterVerifier(String proofType);
}
```

### 메서드

#### createVerifier

| 파라미터   | 타입      | 설명                                              | **M/O** |
| ---------- | --------- | --------------------------------------------------- | ------- |
| proofType  | String    | proof type 식별자 (예: `Secp256r1Signature2018`)   | M       |
| publicKey  | PublicKey | 검증에 사용할 공개키                                | M       |

**반환값:** `ProofVerifier` - 해당 proof type에 대한 검증기 인스턴스

**예외:** `OpenDIDVCException` - proof type이 지원되지 않거나 검증기 생성에 실패한 경우

#### registerVerifier

특정 proof type에 대한 새로운 proof 검증기를 등록하여 추가적인 서명 알고리즘으로의 확장을 가능하게 한다.

| 파라미터            | 타입                | 설명                                                  | **M/O** |
| ------------------- | ------------------- | ------------------------------------------------------- | ------- |
| proofType           | String              | 등록할 proof type                                       | M       |
| verifierConstructor | VerifierConstructor | `PublicKey`로부터 `ProofVerifier`를 생성하는 함수       | M       |

**기본 등록:** `Secp256r1Signature2018` → `Secp256r1Verifier`

<div style="page-break-after: always;"></div>

## 3.3. Secp256r1Verifier

### 설명

`Secp256r1Signature2018`(NIST P-256 / secp256r1 곡선 기반 ECDSA, SHA-256)에 대한 `ProofVerifier` 구현체이다. Compact 서명(65바이트: 1바이트 recovery ID + 64바이트 R\|S)과 압축된 EC 공개키(33바이트)를 지원한다.

### 선언

```java
public class Secp256r1Verifier implements ProofVerifier {
    public Secp256r1Verifier(PublicKey publicKey) throws OpenDIDVCException;
    public boolean verify(byte[] message, String signatureValue) throws OpenDIDVCException;
}
```

### 동작 방식

- 공개키가 P-256/secp256r1 곡선의 `ECPublicKey`여야 하며, 그렇지 않으면 생성 시점에 `OpenDIDVCException`이 발생한다.
- `signatureValue`를 multibase(`z`/`m`/`u`/`f`/`b` 접두사), 표준 Base64, Base64URL 중 하나로 디코딩한다.
- 실제 ECDSA 검증은 `EcdsaSignatureVerifier`에 위임한다.

<div style="page-break-after: always;"></div>

## 3.4. CurveType

### 설명

서명 검증에 사용(또는 사용 예정)되는 타원곡선을 BouncyCastle 곡선명, 표시명, 키 크기, 관련 W3C Linked Data proof type 식별자와 함께 열거한다.

### 선언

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

### 값

| 값         | Proof Type              | 상태                              |
| ---------- | ------------------------ | ----------------------------------- |
| SECP256R1  | Secp256r1Signature2018   | 구현 완료 (`Secp256r1Verifier`)    |
| SECP256K1  | Secp256k1Signature2018   | 정의만 되어 있고 검증기 미구현     |
| ED25519    | Ed25519Signature2018     | 정의만 되어 있고 검증기 미구현     |

<div style="page-break-after: always;"></div>

# 4. 데이터 모델

## 4.1. VerifiableCredential

### 설명

OpenDID 포맷의 W3C Verifiable Credential을 표현한다. `@JsonInclude(NON_NULL)`로 직렬화된다.

### 선언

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

### 속성

| 이름               | 타입                | 설명                                              | **M/O** |
| ------------------ | ------------------- | --------------------------------------------------- | ------- |
| context             | List\<String\>      | JSON-LD `@context`                                  | M       |
| id                  | String              | 자격증명 식별자 (UUID)                              | M       |
| type                | List\<String\>      | 자격증명 타입 (`VerifiableCredential` 포함 필수)    | M       |
| issuer              | Issuer              | 발급자 정보                                          | M       |
| issuanceDate        | String              | 발급 시각 (ISO 8601)                                | O       |
| validFrom           | String              | 유효 시작 시각 (ISO 8601)                           | O       |
| validUntil          | String              | 유효 종료 시각 (ISO 8601)                           | O       |
| credentialSchema    | CredentialSchema    | 자격증명 스키마 참조                                 | O       |
| credentialSubject   | CredentialSubject   | 자격증명의 주체                                      | M       |
| evidence            | List\<Evidence\>    | 자격증명 발급 근거                                   | O       |
| encoding            | String              | 인코딩 (예: `UTF-8`)                                | O       |
| formatVersion       | String              | 포맷 버전 (예: `1.0`)                               | O       |
| language            | String              | 언어 코드 (예: `ko`)                                | O       |
| proof               | Proof               | 암호학적 proof (발급자 서명)                         | M       |

<div style="page-break-after: always;"></div>

## 4.2. VerifiablePresentation

### 설명

OpenDID 포맷의 W3C Verifiable Presentation을 표현한다.

### 선언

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

### 속성

| 이름                    | 타입                        | 설명                                              | **M/O** |
| ----------------------- | --------------------------- | --------------------------------------------------- | ------- |
| context                  | List\<String\>              | JSON-LD `@context`                                  | M       |
| id                       | String                      | Presentation 식별자                                  | M       |
| type                     | List\<String\>              | Presentation 타입 (`VerifiablePresentation` 포함 필수) | M    |
| holder                   | String                      | Presentation 제출자(holder)의 DID                    | M       |
| validFrom                | String                      | 유효 시작 시각 (ISO 8601)                            | O       |
| validUntil               | String                      | 유효 종료 시각 (ISO 8601)                            | O       |
| verifierNonce            | String                      | proof의 `challenge`에 바인딩되는, 검증자가 발급한 nonce | M    |
| verifiableCredential     | List\<VerifiableCredential\> | 내부에 포함된 Verifiable Credential 목록             | M       |
| proof                    | Proof                       | 암호학적 proof (holder 서명)                         | M       |

## 4.3. Proof

### 설명

VC 또는 VP에 첨부되는 Linked Data Proof를 표현한다.

### 선언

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

### 속성

| 이름                | 타입   | 설명                                                          | **M/O** |
| ------------------- | ------ | ---------------------------------------------------------------- | ------- |
| type                 | String | proof type 식별자 (예: `Secp256r1Signature2018`)                 | M       |
| created              | String | proof 생성 시각 (ISO 8601)                                       | O       |
| verificationMethod   | String | proof 생성에 사용된 키를 식별하는 DID URL                        | M       |
| proofPurpose         | String | proof의 목적 (예: `assertionMethod`, `authentication`)           | O       |
| proofValue           | String | 인코딩된 서명 값                                                 | M       |
| domain               | String | Presentation 바인딩을 위한 domain (clientId / redirect_uri)      | O       |
| challenge            | String | Presentation 바인딩(재생 공격 방지)을 위한 nonce                 | O       |

<div style="page-break-after: always;"></div>

## 4.4. Issuer

### 설명

Verifiable Credential의 발급자를 표현한다.

### 선언

```java
@Data
@Builder
public class Issuer {
    @JsonProperty("id")   private String id;
    @JsonProperty("name") private String name;
}
```

### 속성

| 이름 | 타입   | 설명            | **M/O** |
| ---- | ------ | ---------------- | ------- |
| id   | String | 발급자의 DID      | M       |
| name | String | 발급자의 표시 이름 | O       |

## 4.5. CredentialSubject

### 설명

Verifiable Credential의 주체와 그 주체에 대해 주장되는 클레임을 표현한다.

### 선언

```java
@Data
@Builder
public class CredentialSubject {
    @JsonProperty("id")     private String id;
    @JsonProperty("claims") private List<Claim> claims;
}
```

### 속성

| 이름   | 타입          | 설명                    | **M/O** |
| ------ | ------------- | ------------------------ | ------- |
| id     | String        | 주체의 DID                | M       |
| claims | List\<Claim\> | 주체에 대해 주장되는 클레임 | M       |

## 4.6. Claim

### 설명

`CredentialSubject`에 포함되는 개별 클레임을 표현한다.

### 선언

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

### 속성

| 이름      | 타입    | 설명                                    | **M/O** |
| --------- | ------- | ----------------------------------------- | ------- |
| code      | String  | 클레임 코드/식별자                        | M       |
| caption   | String  | 클레임에 대한 사람이 읽을 수 있는 라벨    | O       |
| type      | String  | 클레임 데이터 타입 (예: `text`, `image`)  | O       |
| format    | String  | 표시 형식 힌트                            | O       |
| hideValue | Boolean | 표시 시 값을 마스킹할지 여부              | O       |
| value     | String  | 클레임 값                                 | M       |

<div style="page-break-after: always;"></div>

## 4.7. CredentialSchema

### 설명

자격증명 검증에 사용되는 스키마 정의를 참조한다.

### 선언

```java
@Data
@Builder
public class CredentialSchema {
    @JsonProperty("id")   private String id;
    @JsonProperty("type") private String type;
}
```

### 속성

| 이름 | 타입   | 설명           | **M/O** |
| ---- | ------ | --------------- | ------- |
| id   | String | 스키마 URI       | M       |
| type | String | 스키마 타입 식별자 | M       |

## 4.8. Evidence

### 설명

자격증명 발급을 뒷받침하는 근거를 표현한다.

### 선언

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

### 속성

| 이름               | 타입   | 설명                              | **M/O** |
| ------------------ | ------ | ----------------------------------- | ------- |
| type                | String | 근거 유형                            | M       |
| verifier            | String | 검증을 수행한 주체의 식별자          | O       |
| evidenceDocument    | String | 근거로 사용된 문서 유형              | O       |
| subjectPresence     | String | 주체 실물 대면 여부                  | O       |
| documentPresence    | String | 문서 실물 제시 여부                  | O       |

<div style="page-break-after: always;"></div>

# 5. 유틸리티 API

## 5.1. DateTimeUtils

### 설명

VC/VP의 `validFrom`/`validUntil` 필드에 사용되는 ISO-8601 타임스탬프를 파싱하고 평가하는 유틸리티 메서드이다.

### 선언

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

### 메서드

| 메서드              | 설명                                                                 |
| ------------------- | ---------------------------------------------------------------------- |
| parseToInstant       | ISO-8601 문자열을 `Instant`로 파싱하며, 파싱 실패 시 `OpenDIDVCException` 발생 |
| isCurrentlyValid     | 현재 시각이 `[validFrom, validUntil]` 범위 내에 있으면 `true` 반환      |
| isPast               | 주어진 `Instant`가 현재 시각보다 과거이면 `true` 반환                   |
| isFuture             | 주어진 `Instant`가 현재 시각보다 미래이면 `true` 반환                   |
| formatToIso          | `Instant`를 ISO-8601 문자열로 포맷                                      |

<div style="page-break-after: always;"></div>

## 5.2. JsonUtils

### 설명

canonicalization 및 구조 검사에 내부적으로 사용되는 범용 JSON 헬퍼 메서드이다.

### 선언

```java
public class JsonUtils {
    public static Map<String, Object> parseToMap(String json) throws OpenDIDVCException;
    public static String toJson(Object obj) throws OpenDIDVCException;
    public static boolean isValidJson(String json);
    public static Object getNestedValue(Map<String, Object> map, String path);
    public static String getNestedString(Map<String, Object> map, String path);
}
```

### 메서드

| 메서드            | 설명                                                             |
| ----------------- | -------------------------------------------------------------------- |
| parseToMap         | JSON 문자열을 `Map<String, Object>`로 파싱                          |
| toJson             | 객체를 JSON 문자열로 직렬화                                          |
| isValidJson        | 주어진 문자열이 문법적으로 유효한 JSON이면 `true` 반환                |
| getNestedValue     | 점(dot)으로 구분된 경로를 이용해 맵에서 중첩된 값을 조회              |
| getNestedString    | 점(dot)으로 구분된 경로를 이용해 맵에서 중첩된 값을 `String`으로 조회 |

<div style="page-break-after: always;"></div>

# 6. 에러 처리

## 6.1. OpenDIDVCException

### 설명

OpenDID VC SDK의 기본 체크 예외이다. VC/VP 관련 작업(구조 검증, 서명 검증, canonicalization) 수행 중 실패했을 때 발생한다. 구조화된 에러코드, 메시지, 부가 사유(reason)를 함께 가진다. 전체 에러코드 목록은 [OpenDIDVCSDKError.md](OpenDIDVCSDKError.md)를 참고한다.

### 선언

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

### 속성

| 이름        | 타입   | 설명                              |
| ----------- | ------ | ----------------------------------- |
| errorCode   | String | 에러코드 (예: `SSDKOVC01000`)      |
| errorMsg    | String | 에러코드에 대응하는 에러 메시지    |
| errorReason | String | 부가적인 에러 사유/상세 (nullable) |

<div style="page-break-after: always;"></div>

## 6.2. OpenDIDVCErrorCode

### 설명

OpenDID VC SDK의 모든 에러코드를 정의하는, `OpenDIDVCErrorCodeInterface`를 구현한 enum이다. 에러코드는 `SSDKOVC` + 2자리 카테고리 + 3자리 상세코드 형식(예: `SSDKOVC01000`)을 따른다. 전체 코드, 메시지, 권장 조치 목록은 [OpenDIDVCSDKError.md](OpenDIDVCSDKError.md)를 참고한다.

### 선언

```java
public enum OpenDIDVCErrorCode implements OpenDIDVCErrorCodeInterface {
    // ... 전체 목록은 OpenDIDVCSDKError.md 참고
    ;

    public String getCode();
    public String getMsg();
    public static OpenDIDVCErrorCode getByCode(String code) throws OpenDIDVCException;
}
```

### 카테고리

| 카테고리 | 코드 범위 | 설명                                       |
| -------- | --------- | -------------------------------------------- |
| VP/VC 검증                  | SSDKOVC01xxx | `OpenDIDVCVerifier`에서 발생하는 에러       |
| Proof / 서명 검증           | SSDKOVC02xxx | `ProofVerifierFactory`/`Secp256r1Verifier`에서 발생하는 에러 |
| 암호화 / 키 연산            | SSDKOVC03xxx | 키/곡선 연산에서 발생하는 에러              |
| 데이터 / 유틸리티           | SSDKOVC04xxx | `DateTimeUtils`/`JsonUtils`에서 발생하는 에러 |
| 일반                        | SSDKOVC99xxx | 일반 에러                                    |
