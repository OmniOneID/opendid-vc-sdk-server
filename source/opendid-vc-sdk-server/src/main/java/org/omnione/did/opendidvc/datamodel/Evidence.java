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
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

/**
 * Represents evidence for credential issuance.
 */
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
@JsonInclude(JsonInclude.Include.NON_NULL)
public class Evidence {

  /**
   * Evidence type (e.g., "DocumentVerification").
   */
  @JsonProperty("type")
  private String type;

  /**
   * Verifier DID.
   */
  @JsonProperty("verifier")
  private String verifier;

  /**
   * Document used as evidence.
   */
  @JsonProperty("evidenceDocument")
  private String evidenceDocument;

  /**
   * Subject presence (e.g., "Physical").
   */
  @JsonProperty("subjectPresence")
  private String subjectPresence;

  /**
   * Document presence (e.g., "Physical").
   */
  @JsonProperty("documentPresence")
  private String documentPresence;
}
