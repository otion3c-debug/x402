/**
 * Types for the Agent Trust extension's delivery attestation verification.
 *
 * Based on: x402/specs/extensions/extension-agent-trust.md §3.3–§3.4 (draft v0.8).
 */

/** A state reported for one delivery check (§3.4). Never coerced into a boolean. */
export type DeliveryCheckState =
  | "verified"
  | "not_met"
  | "unverified"
  | "verifier_absent"
  | "could_not_evaluate";

/** The attester's finding against the acceptance criteria (§3.3). */
export type AttestationResult = "met" | "not-met" | "not-evaluated";

/** A delivery proof of `type: "attestation"` (§3.3). */
export interface DeliveryProofAttestation {
  type: "attestation";
  /** DID or EVM address of the attester. */
  attester: string;
  /** The attester's finding against the criteria. */
  attestationResult: AttestationResult | (string & {});
  /** SHA-256 of the delivered bytes (0x-prefixed hex). */
  contentHash: string;
  /** MUST equal the criteriaHash published in PaymentRequired. */
  criteriaHash: string;
  /** The settle transaction this proof belongs to. */
  settleTx: string;
  /** The payment authorization nonce of the request being paid. */
  requestNonce: string;
  /** Signature over the RFC 8785 canonical form of the signed object (§3.3). */
  attesterSignature: string;
  serverSignature?: string;
  receipt?: string;
}

/** The payment-side facts the attestation is checked against (§3.3). */
export interface PaymentContext {
  /** The identifier issued for this exchange. */
  interactionId: string;
  /** The settle transaction for this payment. */
  settleTx: string;
  /** The payment authorization nonce of the request being paid. */
  requestNonce: string;
  /** The server identifier, when known (DID or address). */
  server?: string;
  /** The `payTo` account, when known. */
  payTo?: string;
  /** The delivered bytes (or their UTF-8 text). */
  deliveredBody: string | Uint8Array;
  /** The criteria published in PaymentRequired before payment. */
  paymentRequired?: { criteriaHash?: string };
}

/** The response-side facts the attestation is checked against (§3.3). */
export interface SettlementContext {
  /** The interactionId in the SettlementResponse carrying the proof. */
  interactionId: string;
  deliveryProof: DeliveryProofAttestation;
}

/** Why the verdict came out the way it did. */
export type AttestationVerdictReason =
  | "criteria_not_published"
  | "signature_invalid"
  | "criteria_hash_mismatch"
  | "interaction_mismatch"
  | "settle_tx_mismatch"
  | "request_nonce_mismatch"
  | "content_hash_mismatch"
  | "self_attestation"
  | "attestation_result";

/** The client's verdict on one delivery attestation (§3.3, §3.4). */
export interface AttestationVerdict {
  /** Whether the attestation is usable evidence at all. */
  usable: boolean;
  /** Whether the attester is independent of the server and `payTo`. */
  countsAsIndependent: boolean;
  /** The `criteria` state per the §3.4 mapping table. */
  criteria: DeliveryCheckState;
  /** Machine-readable reason for the verdict. */
  reason: AttestationVerdictReason;
}
