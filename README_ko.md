# OpenDID VC SDK

OpenDID VC SDK Repository에 오신 것을 환영합니다. <br>
이 Repository는 OpenDID Verifiable Credential(VC)과 Verifiable Presentation(VP)을 파싱, 유효성 검증, 서명 검증하기 위한 SDK를 제공합니다.

## 폴더 구조
```
opendid-vc-sdk-server
├── CHANGELOG.md
├── CLA.md
├── CODE_OF_CONDUCT.md
├── CONTRIBUTING.md
├── LICENSE
├── dependencies-license.md
├── MAINTAINERS.md
├── README_ko.md
├── README.md
├── RELEASE-PROCESS.md
├── SECURITY.md
├── docs
│   └── api
│        ├── OPENDID_VC_SDK_API.md
│        ├── OPENDID_VC_SDK_API_ko.md
│        └── OpenDIDVCSDKError.md
└── source
    ├── opendid-vc-sdk-server
    │   ├── build.gradle
    │   ├── gradle
    │   │    └── wrapper
    │   ├── gradlew
    │   ├── gradlew.bat
    │   ├── README_ko.md
    │   ├── README.md
    │   ├── settings.gradle
    │   └── src
    └── release
        └── opendid-vc-sdk-server-1.0.0.jar
```

|  이름 |         역할                    |
| ------- | ------------------------------------ |
| source  |  SDK 소스코드 프로젝트             |
| docs    |  문서                              |
| ┖ api   |  API 가이드 문서                    |
| README.md  |  프로젝트의 전체적인 개요 설명            |
| CLA.md             | Contributor License Agreement                |
| CHANGELOG.md| 프로젝트 버전별 변경사항           |
| CODE_OF_CONDUCT.md| 기여자의 행동강령            |
| CONTRIBUTING.md| 기여 절차 및 방법           |
| LICENSE                 | Apache 2.0                                      |
| dependencies-license.md| 프로젝트 의존성 라이브러리에 대한 라이선스            |
| MAINTAINERS.md          | 유지관리 가이드              |
| RELEASE-PROCESS.md      | 릴리즈 절차                                |
| SECURITY.md| 보안취약점 보고 및 보안정책            |

## 주요 기능

- Verifiable Credential(VC) / Verifiable Presentation(VP) 데이터 모델 파싱 및 유효성 검증
- 암호화 서명 검증 (Secp256r1 / ECDSA)
- Pluggable Verifier 구조를 통한 Proof 검증
- VP/VC 유효기간(Validity Period) 검증

## 빌드 방법
: 본 SDK는 Gradle 프로젝트이므로 Gradle이 설치되어 있어야 합니다.
1. 프로젝트의 `build.gradle` 파일을 열고, 아래와 같이 내용을 추가합니다.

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

2. 사용하는 IDE에서 `Gradle task` 창을 열고 프로젝트의 `Task > Build > Clean and Build`를 실행하거나, 터미널에서 `./gradlew clean build`를 실행합니다.
3. 실행이 완료되면 `{projectPath}/build/libs/` 폴더에 `opendid-vc-sdk-server-1.0.0.jar` 파일이 생성됩니다.

<br>

## 라이브러리

라이브러리는 [Releases](https://github.com/OmniOneID/opendid-vc-sdk-server/releases)에서 찾을 수 있습니다.

## Change Log

버전별 변경 사항과 업데이트 내역은 아래에서 확인할 수 있습니다:
- [Change Log](./CHANGELOG.md)

## 기여

Contributing 및 pull request 제출 절차에 대한 자세한 내용은 [CONTRIBUTING.md](CONTRIBUTING.md)와 [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)를 참조하세요.

## 라이선스
[Apache 2.0](LICENSE)
