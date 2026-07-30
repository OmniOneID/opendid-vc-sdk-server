/*
 * Copyright 2025 OmniOne.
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

import com.fasterxml.jackson.databind.ObjectMapper;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.Security;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import org.bouncycastle.jce.ECNamedCurveTable;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.jce.spec.ECNamedCurveParameterSpec;
import org.bouncycastle.jce.spec.ECPublicKeySpec;
import org.bouncycastle.math.ec.ECPoint;
import org.omnione.did.opendidvc.core.verifier.OpenDIDVCVerifier;
import org.omnione.did.opendidvc.datamodel.VerifiablePresentation;

/**
 * Simple test for OpenDID VC Validator.
 * Run this manually to test VP structure validation.
 */
public class OpenDIDVerifyTest {
  private static ObjectMapper objectMapper = new ObjectMapper();

  public static void main(String[] args) {
    try {
      String holderPublicKeyStr = "At3j0zYtKWJ2BTey0bnbeXD5wgZITZLAPZxo/Rhk7Q0o"; // 주현프로님
      //String holderPublicKeyStr = "Av3c+0pZOBYqtvCDsXWnSyvGLfx2GRGFTdvuC1CIXUea"; // 은정프로님
      String issuerPublicKeyStr = "AkTMgNRjB3AIH4lJwbzplKAhOAG41jQ/6EQR5xLFRD9i";

      String credential = """
{"holder":"did:omn:312Xau2oA7rK9DaW7Re8VRHjvsRW","id":"abfbd22e-0c96-4fbb-b1b1-98ffed90aa4e","validFrom":"2026-02-05T07:37:02Z","verifierNonce":"9085cdf6-1dd0-468c-aca6-2bdd6d5de6b2","proof":{"challenge":"9085cdf6-1dd0-468c-aca6-2bdd6d5de6b2","domain":"redirect_uri:http://192.168.3.130:8088/oid4vp/response","proofValue":"z3qB6ToWncPMBFaLh1sJiVTesLzCBS1X2CxzycVtBgFaDKxxy3rj6paYmuu5nZe4D4ajzaL96AzKk7QQB2AhoAbuxV","created":"2026-02-05T07:37:04Z","proofPurpose":"assertionMethod","type":"Secp256r1Signature2018","verificationMethod":"did:omn:312Xau2oA7rK9DaW7Re8VRHjvsRW?versionId=1#pin"},"type":["VerifiablePresentation"],"validUntil":"2026-02-05T09:00:22Z","verifiableCredential":[{"formatVersion":"1.0","id":"419fb4e4-ea51-47c0-8429-d60765897892","credentialSchema":{"id":"http://192.168.3.130:8091/issuer/api/v1/vc/vcschema?name=toppan-schema","type":"OsdSchemaCredential"},"evidence":[{"evidenceDocument":"BusinessLicense","documentPresence":"Physical","subjectPresence":"Physical","type":"DocumentVerification","verifier":"did:omn:tas"}],"credentialSubject":{"id":"did:omn:312Xau2oA7rK9DaW7Re8VRHjvsRW","claims":[{"code":"toppan-namespace.name","value":"First Last","hideValue":false,"caption":"name","type":"text","format":"plain"}]},"validUntil":"2027-02-05T03:52:25Z","type":["VerifiableCredential"],"issuer":{"id":"did:omn:issuer","name":"issuer"},"proof":{"proofPurpose":"assertionMethod","created":"2026-02-05T03:52:25Z","proofValue":"mH3LbtLuBesdINFEA0taFwZjHWtNG8h4mpIWwJG1U6FSxbQdL5HDxZybItnbi1dd2V4ogE2hlw+vrZQdvpp9bKe0","type":"Secp256r1Signature2018","verificationMethod":"did:omn:issuer?versionId=1#assert"},"issuanceDate":"2026-02-05T03:52:25Z","language":"ko","@context":["https://www.w3.org/ns/credentials/v2"],"validFrom":"2026-02-05T03:52:25Z","encoding":"UTF-8"}],"@context":["https://www.w3.org/ns/credentials/v2"]}
""";

      VerifiablePresentation vp = objectMapper.readValue(credential,
          VerifiablePresentation.class);

      PublicKey holderPublicKey = getPublicKeyObject(
          unCompressPublicKey(Base64.getDecoder().decode(holderPublicKeyStr))
      );

      PublicKey issuerPublicKey = getPublicKeyObject(
          unCompressPublicKey(Base64.getDecoder().decode(issuerPublicKeyStr))
      );

      // Step 3: Create OpenDIDVCVerifier and verify
      OpenDIDVCVerifier verifier = new OpenDIDVCVerifier(holderPublicKey, issuerPublicKey);

      OpenDIDVCVerifier.VerificationResult result = verifier.verify(
          vp,
          null,
          null
      );

      System.out.println("Test successful");
      System.out.println(result.isValid());


    } catch (Exception e) {
      System.err.println("Test failed: " + e.getMessage());
      e.printStackTrace();
    }
  }

  static {
    // Register BouncyCastle provider
    Security.addProvider(new BouncyCastleProvider());
  }
  public static PublicKey getPublicKeyObject(byte[] publicKeyBytes) {
    try {
      KeyFactory keyFactory = KeyFactory.getInstance("EC");
      X509EncodedKeySpec publicKeySpec = new X509EncodedKeySpec(publicKeyBytes);
      return keyFactory.generatePublic(publicKeySpec);
    } catch (Exception e) {
      throw new RuntimeException("Failed to generate PublicKey object", e);
    }
  }

  public static byte[] unCompressPublicKey(byte[] compressedPublicKey) {
    try {
      ECNamedCurveParameterSpec ecParams = ECNamedCurveTable.getParameterSpec("Secp256r1");
      ECPoint uncompressedPoint = ecParams.getCurve().decodePoint(compressedPublicKey);
      ECPublicKeySpec pubKeySpec = new ECPublicKeySpec(uncompressedPoint, ecParams);

      // Use BouncyCastle provider for EC key generation
      KeyFactory keyFactory = KeyFactory.getInstance("EC", "BC");
      return keyFactory.generatePublic(pubKeySpec).getEncoded();
    } catch (Exception e) {
      throw new RuntimeException("Failed to uncompress public key", e);
    }
  }
}
