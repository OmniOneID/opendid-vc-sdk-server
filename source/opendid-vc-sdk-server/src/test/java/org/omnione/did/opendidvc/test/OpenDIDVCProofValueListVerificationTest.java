/*
 * Copyright 2026 OmniOne.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package org.omnione.did.opendidvc.test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.lang.reflect.Method;
import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.security.Security;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.omnione.did.opendidvc.core.verifier.OpenDIDVCVerifier;
import org.omnione.did.opendidvc.datamodel.Claim;
import org.omnione.did.opendidvc.datamodel.CredentialSchema;
import org.omnione.did.opendidvc.datamodel.CredentialSubject;
import org.omnione.did.opendidvc.datamodel.Issuer;
import org.omnione.did.opendidvc.datamodel.Proof;
import org.omnione.did.opendidvc.datamodel.VerifiableCredential;
import org.omnione.did.opendidvc.datamodel.VerifiablePresentation;
import org.omnione.did.opendidvc.exception.OpenDIDVCException;

/**
 * Verifies {@link OpenDIDVCVerifier}'s proofValueList (per-claim selective disclosure
 * signature) path with real ECDSA signatures generated at test time, using the exact
 * same canonicalization {@code OpenDIDVCVerifier} uses internally (invoked via reflection
 * so the test always signs over what the verifier will actually check).
 */
class OpenDIDVCProofValueListVerificationTest {

  private static final ObjectMapper MAPPER = new ObjectMapper();

  private static KeyPair holderKeyPair;
  private static KeyPair issuerKeyPair;

  @BeforeAll
  static void setUpKeys() throws Exception {
    Security.addProvider(new BouncyCastleProvider());
    KeyPairGenerator generator = KeyPairGenerator.getInstance("EC", "BC");
    generator.initialize(new ECGenParameterSpec("secp256r1"), new SecureRandom());
    holderKeyPair = generator.generateKeyPair();
    issuerKeyPair = generator.generateKeyPair();
  }

  @Test
  void verifiesVpWhenVcUsesProofValueList() throws Exception {
    VerifiableCredential vc = buildUnsignedVc(
        Claim.builder().code("org.omnione.campusid.first_name").caption("First Name")
            .type("text").format("plain").value("Gildong").build(),
        Claim.builder().code("org.omnione.campusid.last_name").caption("Last Name")
            .type("text").format("plain").value("Hong").build());

    OpenDIDVCVerifier verifier = new OpenDIDVCVerifier(holderKeyPair.getPublic(), issuerKeyPair.getPublic());
    signVcClaimsIndividually(verifier, vc, issuerKeyPair);

    VerifiablePresentation vp = buildSignedVp(verifier, vc, "nonce-1");

    OpenDIDVCVerifier.VerificationResult result = verifier.verify(vp, "nonce-1", null);

    assertTrue(result.isValid());
    assertEquals(1, result.getDetails().get("verifiedVcCount"));
  }

  @Test
  void rejectsWhenProofValueListSizeMismatchesClaimCount() throws Exception {
    VerifiableCredential vc = buildUnsignedVc(
        Claim.builder().code("org.omnione.campusid.first_name").caption("First Name")
            .type("text").format("plain").value("Gildong").build(),
        Claim.builder().code("org.omnione.campusid.last_name").caption("Last Name")
            .type("text").format("plain").value("Hong").build());

    OpenDIDVCVerifier verifier = new OpenDIDVCVerifier(holderKeyPair.getPublic(), issuerKeyPair.getPublic());
    signVcClaimsIndividually(verifier, vc, issuerKeyPair);
    // Drop one signature so proofValueList.size() (1) != claims.size() (2)
    vc.getProof().setProofValueList(List.of(vc.getProof().getProofValueList().get(0)));

    VerifiablePresentation vp = buildSignedVp(verifier, vc, "nonce-1");

    OpenDIDVCException thrown = assertThrows(OpenDIDVCException.class,
        () -> verifier.verify(vp, "nonce-1", null));
    assertTrue(thrown.getMessage().contains("proofValueList"),
        "expected message to mention proofValueList, was: " + thrown.getMessage());
  }

  @Test
  void rejectsWhenClaimValueTamperedAfterSigning() throws Exception {
    VerifiableCredential vc = buildUnsignedVc(
        Claim.builder().code("org.omnione.campusid.first_name").caption("First Name")
            .type("text").format("plain").value("Gildong").build(),
        Claim.builder().code("org.omnione.campusid.last_name").caption("Last Name")
            .type("text").format("plain").value("Hong").build());

    OpenDIDVCVerifier verifier = new OpenDIDVCVerifier(holderKeyPair.getPublic(), issuerKeyPair.getPublic());
    signVcClaimsIndividually(verifier, vc, issuerKeyPair);

    // Tamper with a disclosed claim's value after signing
    vc.getCredentialSubject().getClaims().get(0).setValue("Tampered");

    VerifiablePresentation vp = buildSignedVp(verifier, vc, "nonce-1");

    assertThrows(OpenDIDVCException.class, () -> verifier.verify(vp, "nonce-1", null));
  }

  // ========== Fixture builders ==========

  private VerifiableCredential buildUnsignedVc(Claim... claims) {
    return VerifiableCredential.builder()
        .context(List.of("https://www.w3.org/ns/credentials/v2"))
        .id("419fb4e4-ea51-47c0-8429-d60765897892")
        .type(List.of("VerifiableCredential"))
        .issuer(Issuer.builder().id("did:omn:issuer").name("issuer").build())
        .issuanceDate("2026-01-01T00:00:00Z")
        .validFrom("2026-01-01T00:00:00Z")
        .validUntil("2027-01-01T00:00:00Z")
        .credentialSchema(CredentialSchema.builder()
            .id("https://campusid.omnione.org/issuer/api/v1/vc/vcschema?name=student_id")
            .type("OsdSchemaCredential")
            .build())
        .credentialSubject(CredentialSubject.builder()
            .id("did:omn:holder")
            .claims(new ArrayList<>(List.of(claims)))
            .build())
        .proof(Proof.builder()
            .type("Secp256r1Signature2018")
            .created("2026-01-01T00:00:00Z")
            .proofPurpose("assertionMethod")
            .verificationMethod("did:omn:issuer?versionId=1#assert")
            .build())
        .build();
  }

  /**
   * Signs each claim of {@code vc} individually and sets the resulting signatures as
   * {@code vc.getProof().proofValueList}, using the exact same per-claim canonicalization
   * {@code OpenDIDVCVerifier} will reconstruct at verification time.
   */
  private void signVcClaimsIndividually(OpenDIDVCVerifier verifier, VerifiableCredential vc,
      KeyPair signingKeyPair) throws Exception {
    List<String> proofValueList = new ArrayList<>();
    for (Claim claim : vc.getCredentialSubject().getClaims()) {
      VerifiableCredential singleClaimVc = cloneWithSingleClaim(vc, claim);
      byte[] message = invokeCreateCanonicalMessage(verifier, singleClaimVc);
      proofValueList.add(sign(signingKeyPair, message));
    }
    vc.getProof().setProofValueList(proofValueList);
  }

  private VerifiablePresentation buildSignedVp(OpenDIDVCVerifier verifier, VerifiableCredential vc,
      String nonce) throws Exception {
    VerifiablePresentation vp = VerifiablePresentation.builder()
        .context(List.of("https://www.w3.org/ns/credentials/v2"))
        .id("abfbd22e-0c96-4fbb-b1b1-98ffed90aa4e")
        .type(List.of("VerifiablePresentation"))
        .holder("did:omn:holder")
        .verifierNonce(nonce)
        .verifiableCredential(List.of(vc))
        .proof(Proof.builder()
            .type("Secp256r1Signature2018")
            .created("2026-01-01T00:00:00Z")
            .proofPurpose("authentication")
            .verificationMethod("did:omn:holder?versionId=1#auth")
            .challenge(nonce)
            .build())
        .build();

    byte[] vpMessage = invokeCreateCanonicalMessage(verifier, vp);
    vp.getProof().setProofValue(sign(holderKeyPair, vpMessage));
    return vp;
  }

  private VerifiableCredential cloneWithSingleClaim(VerifiableCredential vc, Claim claim)
      throws Exception {
    String json = MAPPER.writeValueAsString(vc);
    VerifiableCredential cloned = MAPPER.readValue(json, VerifiableCredential.class);
    cloned.getCredentialSubject().setClaims(List.of(claim));
    return cloned;
  }

  private static byte[] invokeCreateCanonicalMessage(OpenDIDVCVerifier verifier, Object document)
      throws Exception {
    Method method = OpenDIDVCVerifier.class.getDeclaredMethod("createCanonicalMessage", Object.class);
    method.setAccessible(true);
    return (byte[]) method.invoke(verifier, document);
  }

  private static String sign(KeyPair keyPair, byte[] message) throws Exception {
    Signature signature = Signature.getInstance("SHA256withECDSA", "BC");
    signature.initSign(keyPair.getPrivate());
    signature.update(message);
    byte[] compact = derToCompact(signature.sign());
    return Base64.getEncoder().encodeToString(compact);
  }

  /**
   * Converts a DER-encoded ECDSA signature to the 65-byte compact format
   * (1-byte recovery id placeholder + 32-byte R + 32-byte S) expected by
   * {@code EcdsaSignatureVerifier}/{@code Secp256r1Verifier}.
   */
  private static byte[] derToCompact(byte[] der) {
    ASN1Sequence sequence = ASN1Sequence.getInstance(der);
    BigInteger r = ASN1Integer.getInstance(sequence.getObjectAt(0)).getValue();
    BigInteger s = ASN1Integer.getInstance(sequence.getObjectAt(1)).getValue();

    byte[] compact = new byte[65];
    compact[0] = 0; // recovery id is not consumed by the verifier
    System.arraycopy(toFixed32(r), 0, compact, 1, 32);
    System.arraycopy(toFixed32(s), 0, compact, 33, 32);
    return compact;
  }

  private static byte[] toFixed32(BigInteger value) {
    byte[] bytes = value.toByteArray();
    byte[] result = new byte[32];
    if (bytes.length <= 32) {
      System.arraycopy(bytes, 0, result, 32 - bytes.length, bytes.length);
    } else {
      // Drop the leading sign byte BigInteger may have added
      System.arraycopy(bytes, bytes.length - 32, result, 0, 32);
    }
    return result;
  }
}
