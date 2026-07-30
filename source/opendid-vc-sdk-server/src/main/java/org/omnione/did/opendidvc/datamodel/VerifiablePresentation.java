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
 * Represents a W3C Verifiable Presentation in OpenDID format.
 */
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
@JsonInclude(JsonInclude.Include.NON_NULL)
public class VerifiablePresentation {

  /**
   * JSON-LD context.
   */
  @JsonProperty("@context")
  private List<String> context;

  /**
   * Presentation identifier (UUID).
   */
  @JsonProperty("id")
  private String id;

  /**
   * Presentation types (must include "VerifiablePresentation").
   */
  @JsonProperty("type")
  private List<String> type;

  /**
   * Holder's DID.
   */
  @JsonProperty("holder")
  private String holder;

  /**
   * Valid from timestamp in ISO 8601 format.
   */
  @JsonProperty("validFrom")
  private String validFrom;

  /**
   * Valid until timestamp in ISO 8601 format.
   */
  @JsonProperty("validUntil")
  private String validUntil;

  /**
   * Nonce provided by the verifier.
   */
  @JsonProperty("verifierNonce")
  private String verifierNonce;

  /**
   * List of Verifiable Credentials included in this presentation.
   */
  @JsonProperty("verifiableCredential")
  private List<VerifiableCredential> verifiableCredential;

  /**
   * Cryptographic proof (holder's signature).
   */
  @JsonProperty("proof")
  private Proof proof;
}
