# OpenDID VC SDK

Welcome to the OpenDID VC SDK Repository. <br>
This repository provides an SDK for parsing, validating, and verifying OpenDID Verifiable Credentials (VC) and Verifiable Presentations (VP).

## Folder Structure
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

| Name                    | Description                                     |
| ----------------------- | ----------------------------------------------- |
| source                  | SDK source code project                         |
| docs                    | Documentation                                   |
| ┖ api                   | API guide documentation                         |
| README.md               | Overview and description of the project         |
| CLA.md                  | Contributor License Agreement                   |
| CHANGELOG.md            | Version-specific changes in the project         |
| CODE_OF_CONDUCT.md      | Code of conduct for contributors                |
| CONTRIBUTING.md         | Contribution guidelines and procedures          |
| LICENSE                 | Apache 2.0                                      |
| dependencies-license.md | Licenses for the project's dependency libraries |
| MAINTAINERS.md          | General guidelines for maintaining              |
| RELEASE-PROCESS.md      | Release process                                 |
| SECURITY.md             | Security policies and vulnerability reporting   |

## Features

- Parse and validate Verifiable Credential (VC) and Verifiable Presentation (VP) data models
- Cryptographic signature verification (Secp256r1 / ECDSA)
- Proof verification with pluggable verifier architecture
- VP/VC validity period checking

## Build Method
: Create a JAR file based on the build.gradle file of this SDK project.
1. Open the `build.gradle` file of your project and add a task from the configuration file as shown below.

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

2. Open the `Gradle` tab in IDE and run the project's `Task > Build > Clean and Build` task, or type './gradlew clean build' in a terminal.
3. Once the execution is complete, the `opendid-vc-sdk-server-1.0.0.jar` file will be generated in the `{projectPath}/build/libs/` folder.

<br>

## Libraries

Libraries can be found in the [Releases](https://github.com/OmniOneID/opendid-vc-sdk-server/releases).

## Change Log

The Change Log provides detailed records of version-specific changes and updates. You can check it here:
- [Change Log](./CHANGELOG.md)

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) for details on the contribution and pull request submission process.

## License
[Apache 2.0](LICENSE)
