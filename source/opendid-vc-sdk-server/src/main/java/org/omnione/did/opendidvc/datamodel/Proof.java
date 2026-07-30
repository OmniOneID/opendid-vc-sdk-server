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

package org.omnione.did.opendidvc.datamodel;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.annotation.JsonProperty;
import java.util.List;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

/**
 * Represents a cryptographic proof in OpenDID VC/VP.
 */
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
@JsonInclude(JsonInclude.Include.NON_NULL)
public class Proof {

  /**
   * Signature algorithm type (e.g., "Secp256r1Signature2018").
   */
  @JsonProperty("type")
  private String type;

  /**
   * Creation timestamp in ISO 8601 format.
   */
  @JsonProperty("created")
  private String created;

  /**
   * Verification method identifier (e.g., "did:omn:issuer?versionId=1#assert").
   */
  @JsonProperty("verificationMethod")
  private String verificationMethod;

  /**
   * Purpose of the proof (e.g., "assertionMethod", "authentication").
   */
  @JsonProperty("proofPurpose")
  private String proofPurpose;

  /**
   * Base64-encoded signature value.
   */
  @JsonProperty("proofValue")
  private String proofValue;

  /**
   * Per-claim signature values for selective disclosure (VC proof only).
   * Index i corresponds to credentialSubject.claims[i]. Alternative to proofValue —
   * exactly one of the two must be present.
   */
  @JsonProperty("proofValueList")
  private List<String> proofValueList;

  /**
   * Domain identifier (VP proof only).
   * Format: "redirect_uri:http://..."
   */
  @JsonProperty("domain")
  private String domain;

  /**
   * Challenge/nonce value (VP proof only).
   */
  @JsonProperty("challenge")
  private String challenge;
}
