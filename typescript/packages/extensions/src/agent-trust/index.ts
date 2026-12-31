/**
 * Agent Trust Extension (x402) — reference verification utilities
 *
 * Spec: specs/extensions/extension-agent-trust.md
 */

export type {
  AttestationResult,
  AttestationVerdict,
  AttestationVerdictReason,
  DeliveryCheckState,
  DeliveryProofAttestation,
  PaymentContext,
  SettlementContext,
} from "./types";

export {
  ATTESTATION_SIGNED_FIELDS,
  evaluateDeliveryAttestation,
  isEvmAddress,
  sameParty,
  verifyAttesterSignature,
} from "./verify";
