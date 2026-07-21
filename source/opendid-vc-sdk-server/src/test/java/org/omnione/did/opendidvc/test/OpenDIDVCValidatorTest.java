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
import java.io.File;
import org.omnione.did.opendidvc.core.validator.OpenDIDVCValidator;
import org.omnione.did.opendidvc.datamodel.VerifiablePresentation;

/**
 * Simple test for OpenDID VC Validator.
 * Run this manually to test VP structure validation.
 */
public class OpenDIDVCValidatorTest {

  public static void main(String[] args) {
    try {
      // Load sample VP from JSON file
      String sampleVpJson = """
          {
            "@context": ["https://www.w3.org/ns/credentials/v2"],
            "id": "1064cba7-e2f3-4e36-9cd5-520e58f255aa",
            "type": ["VerifiablePresentation"],
            "holder": "did:omn:EV6q93FijY49yMgks22LEgcSyCj",
            "validFrom": "2025-11-20T04:54:27Z",
            "validUntil": "2025-11-20T06:17:47Z",
            "verifierNonce":"mkQfwVQQvVWt2BsG9ZRXS4w",
            "verifiableCredential": [
              {
                "@context": ["https://www.w3.org/ns/credentials/v2"],
                "id": "72495b1b-4f1f-46a6-867e-c4d57979d0ca",
                "type": ["VerifiableCredential"],
                "issuer": {
                  "id": "did:omn:issuer",
                  "name": "issuer"
                },
                "issuanceDate": "2025-11-20T04:52:14Z",
                "validFrom": "2025-11-20T04:52:14Z",
                "validUntil": "2026-11-20T04:52:14Z",
                "credentialSubject": {
                  "id": "did:omn:EV6q93FijY49yMgks22LEgcSyCj",
                  "claims": [
                    {
                      "code": "person.basic.name",
                      "caption": "Full Name",
                      "type": "text",
                      "format": "plain",
                      "hideValue": false,
                      "value": "First Last"
                    }
                  ]
                },
                "proof": {
                  "type": "Secp256r1Signature2018",
                  "created": "2025-11-20T04:52:14Z",
                  "verificationMethod": "did:omn:issuer?versionId=1#assert",
                  "proofPurpose": "assertionMethod",
                  "proofValue": "mHyt5MEuQcaJ0jh3Rm11y8kACtpC9gLH9GBwTCkXI2Awpb83fdHeUgMWvdqFER0sE1FZtPoLywotLAaWkET41GWQ"
                }
              }
            ],
            "proof": {
              "type": "Secp256r1Signature2018",
              "created": "2025-11-20T04:54:27Z",
              "verificationMethod": "did:omn:EV6q93FijY49yMgks22LEgcSyCj?versionId=1#bio",
              "proofPurpose": "assertionMethod",
              "proofValue": "z3t4KHrSvdqF3zMxNCfWfSQ4cWW3dZs7FuyMr63nMwTZsV5ZVJpJ5hrCeq6Y5EzKdXys24izqfApEQGGAx43sBpQfJ",
              "domain": "redirect_uri:http://10.48.201.106:8082/oid4vp/response",
              "challenge": "ebe4cf59-c87f-41ee-b7b4-c50e66acf706"
           }
          }
          """;

      ObjectMapper objectMapper = new ObjectMapper();
      VerifiablePresentation vp = objectMapper.readValue(sampleVpJson,
          VerifiablePresentation.class);

      System.out.println("=== VP Parsed Successfully ===");
      System.out.println("VP ID: " + vp.getId());
      System.out.println("Holder: " + vp.getHolder());
      System.out.println("Nonce: " + vp.getVerifierNonce());
      System.out.println();

      // Validate structure
      OpenDIDVCValidator validator = new OpenDIDVCValidator();
      OpenDIDVCValidator.ValidationResult result = validator.validateVerifiablePresentation(vp);

      System.out.println("=== Validation Result ===");
      System.out.println("Valid: " + result.isValid());
      System.out.println("Errors: " + result.getErrors());
      System.out.println("Metadata: " + result.getMetadata());
      System.out.println();

      if (result.isValid()) {
        System.out.println("✅ VP structure validation PASSED");
      } else {
        System.out.println("❌ VP structure validation FAILED");
        result.getErrors().forEach(error -> System.out.println("  - " + error));
      }

    } catch (Exception e) {
      System.err.println("Test failed: " + e.getMessage());
      e.printStackTrace();
    }
  }
}
