# OpenDID VC SDK Guide
This document is a guide for using the OpenDID VC SDK, providing functionality to parse, validate, and cryptographically verify Verifiable Credentials (VC) and Verifiable Presentations (VP) required by Open DID.

## S/W Specifications
| Category | Details                |
|------|----------------------------|
| Language  | Java 21|
| Build System  | Gradle 8.14 |

<br>

## Build Instructions
: Since this SDK is a Gradle project, Gradle must be installed
1. Open the `build.gradle` file of the project and add the following content:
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

2. In the IDE, open the `Gradle task` window and execute the `build > build` task for the project, or run `./gradlew clean build` in a terminal.
3. Once the execution is complete, the `opendid-vc-sdk-server-1.0.0.jar` file will be generated in the `{projectPath}/build/libs/` folder.

<br>

## SDK Integration Instructions
1. Copy the `opendid-vc-sdk-server-1.0.0.jar` file to the `libs` directory of your app project.
2. Add the following dependencies to the build.gradle file of your app project:

```groovy
    implementation 'org.bouncycastle:bcpkix-jdk18on:1.80'
    implementation 'com.fasterxml.jackson.core:jackson-core:2.15.2'
    implementation 'com.fasterxml.jackson.core:jackson-databind:2.15.2'
    implementation 'com.fasterxml.jackson.core:jackson-annotations:2.15.2'
    implementation 'org.slf4j:slf4j-api:2.0.9'

    implementation files('libs/opendid-vc-sdk-server-1.0.0.jar')
```

3. Synchronize `Gradle` to ensure that the dependencies are added correctly.

<br>

## API Specification
| Category | API Documentation Link |
|------|----------------------------|
| OpenDIDVCValidator  | [OpenDID VC SDK - OpenDIDVCValidator API](../../docs/api/OPENDID_VC_SDK_API.md) |
| OpenDIDVCVerifier  | [OpenDID VC SDK - OpenDIDVCVerifier API](../../docs/api/OPENDID_VC_SDK_API.md) |
| ProofVerifier / ProofVerifierFactory  | [OpenDID VC SDK - ProofVerifier API](../../docs/api/OPENDID_VC_SDK_API.md) |

### OpenDIDVCValidator
The OpenDIDVCValidator provides structural (schema-level) validation of VC/VP data models, without cryptographic verification.<br>
Key features include:

* <b>Verifiable Presentation Validation</b>: Validates required `@context`/`type`, `id`, `holder`, `verifierNonce`, embedded `VerifiableCredential` list, and `proof`.
* <b>Verifiable Credential Validation</b>: Validates required `@context`/`type`, `id`, `issuer`, `credentialSubject`, and `proof`.
* <b>Validity Period Metadata</b>: Records `validFrom`/`validUntil` validity as metadata for further inspection.

### OpenDIDVCVerifier
The OpenDIDVCVerifier provides cryptographic signature verification for a Verifiable Presentation and its embedded Verifiable Credentials.<br>
Key features include:

* <b>Structural + Signature Verification</b>: Runs `OpenDIDVCValidator` first, then verifies VP proof `challenge`/`domain`, VP signature (holder key), and each VC signature (issuer key).
* <b>Presentation Binding</b>: Validates the VP proof's `challenge` (nonce) and `domain` against expected values to prevent replay attacks.
* <b>Canonical Message Construction</b>: Builds a canonical JSON message (sorted keys, proofValue removed) matching the original signing input for verification.

### ProofVerifier / ProofVerifierFactory
Provides a pluggable architecture for cryptographic proof (signature) verification.<br>
Key features include:

* <b>Extensible Registry</b>: New signature algorithms/curves can be registered at runtime via `ProofVerifierFactory.registerVerifier`.
* <b>Secp256r1Signature2018</b>: Built-in ECDSA verifier over the NIST P-256 (secp256r1) curve.
* <b>CurveType</b>: Enumerates supported/planned curves (`SECP256R1`, `SECP256K1`, `ED25519`) with their proof type identifiers.

<br/>

## Data Class
These are the Data classes used in the OpenDID VC SDK, and their main functions are as follows:
* <b>VerifiableCredential</b>: Represents a W3C Verifiable Credential — `issuer`, `credentialSubject`, `validFrom`/`validUntil`, `proof`, etc.
* <b>VerifiablePresentation</b>: Represents a W3C Verifiable Presentation — `holder`, `verifierNonce`, embedded `VerifiableCredential` list, `proof`.
* <b>Proof</b>: Represents a Linked Data Proof — `type`, `verificationMethod`, `proofValue`, `domain`, `challenge`.

See [OpenDID VC SDK API](../../docs/api/OPENDID_VC_SDK_API.md) for the full list of data classes and fields.
