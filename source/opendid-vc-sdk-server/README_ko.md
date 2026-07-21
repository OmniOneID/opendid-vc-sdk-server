# OpenDID VC SDK 가이드
본 문서는 Open DID에서 요구하는 Verifiable Credential(VC)과 Verifiable Presentation(VP)의 파싱, 유효성 검증, 암호학적 서명 검증 기능을 제공하는 OpenDID VC SDK의 사용 가이드입니다.

## S/W 사양
| Category | Details                |
|------|----------------------------|
| Language  | Java 21|
| Build System  | Gradle 8.14 |

<br>

## 빌드 방법
: 본 SDK는 Gradle 프로젝트이므로 Gradle이 설치되어 있어야 합니다.
1. 프로젝트의 `build.gradle` 파일을 열고 아래 내용을 추가합니다.
```groovy
plugins {
    id 'java-library'
}

repositories {
    mavenCentral()
    maven { url 'https://jitpack.io' }
}

group = 'com.github.DevOmniOneID'

jar {
    archiveBaseName.set('opendid-vc-sdk-server')
    archiveVersion.set('1.0.0')
    archiveClassifier.set('')
}

java {
    sourceCompatibility = '21'
    targetCompatibility = '21'
}

dependencies {
    implementation 'org.bouncycastle:bcpkix-jdk18on:1.80'
    implementation 'com.fasterxml.jackson.core:jackson-core:2.15.2'
    implementation 'com.fasterxml.jackson.core:jackson-databind:2.15.2'
    implementation 'com.fasterxml.jackson.core:jackson-annotations:2.15.2'
    implementation 'org.slf4j:slf4j-api:2.0.9'
}
```

2. 사용하는 IDE에서 `Gradle task` 창을 열고 프로젝트의 `build > build` 태스크를 실행하거나, 터미널에서 `./gradlew clean build`를 실행합니다.
3. 실행이 완료되면 `{projectPath}/build/libs/` 폴더에 `opendid-vc-sdk-server-1.0.0.jar` 파일이 생성됩니다.

<br>

## SDK 연동 방법
1. 앱 프로젝트의 `libs` 디렉토리에 `opendid-vc-sdk-server-1.0.0.jar` 파일을 복사합니다.
2. 앱 프로젝트의 build.gradle 파일에 아래 의존성을 추가합니다.

```groovy
    implementation 'org.bouncycastle:bcpkix-jdk18on:1.80'
    implementation 'com.fasterxml.jackson.core:jackson-core:2.15.2'
    implementation 'com.fasterxml.jackson.core:jackson-databind:2.15.2'
    implementation 'com.fasterxml.jackson.core:jackson-annotations:2.15.2'
    implementation 'org.slf4j:slf4j-api:2.0.9'

    implementation files('libs/opendid-vc-sdk-server-1.0.0.jar')
```

3. `Gradle`을 동기화하여 의존성이 제대로 추가되었는지 확인합니다.

<br>

## API 명세
| Category | API 문서 링크 |
|------|----------------------------|
| OpenDIDVCValidator  | [OpenDID VC SDK - OpenDIDVCValidator API](../../docs/api/OPENDID_VC_SDK_API_ko.md) |
| OpenDIDVCVerifier  | [OpenDID VC SDK - OpenDIDVCVerifier API](../../docs/api/OPENDID_VC_SDK_API_ko.md) |
| ProofVerifier / ProofVerifierFactory  | [OpenDID VC SDK - ProofVerifier API](../../docs/api/OPENDID_VC_SDK_API_ko.md) |

### OpenDIDVCValidator
OpenDIDVCValidator는 암호학적 검증 없이 VC/VP 데이터 모델의 구조(스키마 수준) 유효성을 검증합니다.<br>
주요 기능은 다음과 같습니다:

* <b>Verifiable Presentation 검증</b>: 필수 `@context`/`type`, `id`, `holder`, `verifierNonce`, 내부에 포함된 `VerifiableCredential` 목록, `proof`를 검증합니다.
* <b>Verifiable Credential 검증</b>: 필수 `@context`/`type`, `id`, `issuer`, `credentialSubject`, `proof`를 검증합니다.
* <b>유효기간 메타데이터</b>: `validFrom`/`validUntil` 유효 여부를 메타데이터로 기록하여 추가 확인이 가능합니다.

### OpenDIDVCVerifier
OpenDIDVCVerifier는 Verifiable Presentation과 그 안에 포함된 Verifiable Credential들에 대한 암호학적 서명 검증을 제공합니다.<br>
주요 기능은 다음과 같습니다:

* <b>구조 검증 + 서명 검증</b>: 먼저 `OpenDIDVCValidator`로 구조를 검증한 뒤, VP proof의 `challenge`/`domain`, holder 키를 이용한 VP 서명, issuer 키를 이용한 각 VC 서명을 검증합니다.
* <b>Presentation Binding</b>: 재생 공격 방지를 위해 VP proof의 `challenge`(nonce)와 `domain`을 기대값과 비교 검증합니다.
* <b>Canonical Message 구성</b>: 서명 시 사용된 원본 입력과 동일하게 키를 정렬하고 proofValue를 제거한 canonical JSON 메시지를 생성하여 검증에 사용합니다.

### ProofVerifier / ProofVerifierFactory
암호학적 proof(서명) 검증을 위한 확장 가능한(pluggable) 구조를 제공합니다.<br>
주요 기능은 다음과 같습니다:

* <b>확장 가능한 레지스트리</b>: `ProofVerifierFactory.registerVerifier`를 통해 런타임에 새로운 서명 알고리즘/곡선을 등록할 수 있습니다.
* <b>Secp256r1Signature2018</b>: NIST P-256(secp256r1) 곡선 기반 ECDSA 검증기가 기본 제공됩니다.
* <b>CurveType</b>: 지원(예정) 곡선(`SECP256R1`, `SECP256K1`, `ED25519`)과 해당 proof type 식별자를 열거합니다.

<br/>

## Data Class
OpenDID VC SDK에서 사용하는 Data 클래스이며 주요 기능은 다음과 같습니다:
* <b>VerifiableCredential</b>: W3C Verifiable Credential을 표현합니다 — `issuer`, `credentialSubject`, `validFrom`/`validUntil`, `proof` 등.
* <b>VerifiablePresentation</b>: W3C Verifiable Presentation을 표현합니다 — `holder`, `verifierNonce`, 내부에 포함된 `VerifiableCredential` 목록, `proof`.
* <b>Proof</b>: Linked Data Proof를 표현합니다 — `type`, `verificationMethod`, `proofValue`, `domain`, `challenge`.

전체 데이터 클래스 및 필드 목록은 [OpenDID VC SDK API](../../docs/api/OPENDID_VC_SDK_API_ko.md) 문서를 참고하세요.
