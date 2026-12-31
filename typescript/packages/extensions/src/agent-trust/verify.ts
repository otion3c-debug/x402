/**
 * Agent Trust Extension — delivery attestation verification (reference implementation)
 *
 * Implements the client-side decision in
 * `specs/extensions/extension-agent-trust.md` §3.3 (attestation verification rules)
 * and §3.4 (the `criteria` state mapping) for `deliveryProof.type === "attestation"`.
 *
 * Conformance: the 17 signed cases in
 * `test/fixtures/agent-trust-conformance-cases.json` (babyblueviper1,
 * preaction-governance-conformance at
 * `a0a34a156d453135e04ef00ba5cff028f5dcdbd1`, examples/x402-attested-delivery) are
 * exercised by `test/agent-trust.test.ts`.
 *
 * Attester keys: an EVM address signs with EIP-191 `personal_sign` over the RFC 8785
 * canonical bytes; an Ed25519 `did:key` signs with Ed25519 over the same bytes. Other
 * `did:key` multicodecs are not supported here and yield an unusable attestation.
 */

import { recoverMessageAddress, type Hex } from "viem";
import { ed25519 } from "@noble/curves/ed25519";
import { base58 } from "@scure/base";
import { getCanonicalBytes } from "../offer-receipt/signing";
import type {
  AttestationResult,
  AttestationVerdict,
  AttestationVerdictReason,
  DeliveryCheckState,
  DeliveryProofAttestation,
  PaymentContext,
  SettlementContext,
} from "./types";

/** The members covered by `attesterSignature` (§3.3). */
export const ATTESTATION_SIGNED_FIELDS = [
  "attestationResult",
  "attester",
  "contentHash",
  "criteriaHash",
  "interactionId",
  "requestNonce",
  "settleTx",
] as const;

/** `attestationResult` → `criteria` state, for a usable independent attestation (§3.4). */
const RESULT_TO_CRITERIA: Record<AttestationResult, DeliveryCheckState> = {
  met: "verified",
  "not-met": "not_met",
  "not-evaluated": "verifier_absent",
};

const EVM_ADDRESS = /^0x[0-9a-fA-F]{40}$/;

/**
 * Whether a value is an EVM address (0x + 40 hex chars).
 *
 * @param value - The identifier to test
 * @returns True when the value is an EVM address
 */
export function isEvmAddress(value: string): boolean {
  return EVM_ADDRESS.test(value);
}

/**
 * Compare two party identifiers. EVM addresses are 20 bytes: checksum casing is not
 * significant (§3.3 address comparison). Anything else (e.g. DIDs) is compared as-is.
 *
 * @param a - The first party identifier
 * @param b - The second party identifier
 * @returns True when both identifiers name the same party
 */
export function sameParty(a: string, b: string): boolean {
  if (isEvmAddress(a) && isEvmAddress(b)) {
    return a.toLowerCase() === b.toLowerCase();
  }
  return a === b;
}

/**
 * Turn delivered text or bytes into bytes for hashing.
 *
 * @param value - A UTF-8 string or raw bytes
 * @returns The UTF-8 bytes
 */
function toBytes(value: string | Uint8Array): Uint8Array {
  return typeof value === "string" ? new TextEncoder().encode(value) : value;
}

/**
 * Decode a 0x-prefixed hex string into bytes.
 *
 * @param hex - The 0x-prefixed hex string
 * @returns The decoded bytes, or null when the input is not valid hex
 */
function hexToBytes(hex: string): Uint8Array | null {
  if (!/^0x[0-9a-fA-F]*$/.test(hex) || hex.length % 2 !== 0) return null;
  const bytes = new Uint8Array((hex.length - 2) / 2);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(hex.slice(2 + i * 2, 4 + i * 2), 16);
  }
  return bytes;
}

/**
 * SHA-256 of bytes as a 0x-prefixed lowercase hex string.
 *
 * @param bytes - The bytes to hash
 * @returns The 0x-prefixed SHA-256 digest
 */
async function sha256Hex(bytes: Uint8Array): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", bytes as unknown as BufferSource);
  return (
    "0x" +
    Array.from(new Uint8Array(digest))
      .map(b => b.toString(16).padStart(2, "0"))
      .join("")
  );
}

/**
 * Build the object covered by `attesterSignature`. Returns null when a signed member is
 * missing or not a string — an attestation that cannot be read is not one that holds.
 *
 * @param proof - The delivery proof carrying attestation fields
 * @param interactionId - The interactionId to sign over (from the settlement response)
 * @returns The signed object, or null when a signed member is missing
 */
function signedObject(
  proof: DeliveryProofAttestation,
  interactionId: unknown,
): Record<(typeof ATTESTATION_SIGNED_FIELDS)[number], string> | null {
  const values: Record<string, unknown> = { ...proof, interactionId };
  const signed: Record<string, string> = {};
  for (const field of ATTESTATION_SIGNED_FIELDS) {
    const value = values[field];
    if (typeof value !== "string" || value.length === 0) return null;
    signed[field] = value;
  }
  return signed as Record<(typeof ATTESTATION_SIGNED_FIELDS)[number], string>;
}

/**
 * Verify `attesterSignature` over the canonical bytes under the key named by `attester`.
 *
 * - EVM address: EIP-191 `personal_sign` — recover the signer and compare 20-byte addresses.
 * - Ed25519 `did:key`: Ed25519 over the same RFC 8785 bytes.
 * Anything that cannot be read or verified returns false.
 *
 * @param attester - The DID or address named as the attester
 * @param signature - The 0x-prefixed signature bytes
 * @param canonicalBytes - The RFC 8785 canonical bytes that were signed
 * @returns True when the signature holds under the attester's key
 */
export async function verifyAttesterSignature(
  attester: string,
  signature: string,
  canonicalBytes: Uint8Array,
): Promise<boolean> {
  if (isEvmAddress(attester)) {
    if (!/^0x[0-9a-fA-F]+$/.test(signature)) return false;
    try {
      const recovered = await recoverMessageAddress({
        message: { raw: canonicalBytes },
        signature: signature as Hex,
      });
      return sameParty(recovered, attester);
    } catch {
      return false;
    }
  }

  if (attester.startsWith("did:key:z")) {
    let raw: Uint8Array;
    try {
      raw = base58.decode(attester.slice("did:key:".length + 1));
    } catch {
      return false;
    }
    // multicodec 0xed 0x01 = Ed25519 public key (32 bytes)
    if (raw.length !== 34 || raw[0] !== 0xed || raw[1] !== 0x01) return false;
    const sigBytes = hexToBytes(signature);
    if (!sigBytes || sigBytes.length !== 64) return false;
    try {
      return ed25519.verify(sigBytes, canonicalBytes, raw.slice(2));
    } catch {
      return false;
    }
  }

  return false;
}

/**
 * Construct an attestation verdict from its three pinned outcomes plus a reason.
 *
 * @param usable - Whether the attestation is usable evidence
 * @param countsAsIndependent - Whether the attester is independent
 * @param criteria - The `criteria` state from the §3.4 mapping
 * @param reason - The machine-readable reason code
 * @returns The verdict object
 */
function verdict(
  usable: boolean,
  countsAsIndependent: boolean,
  criteria: DeliveryCheckState,
  reason: AttestationVerdictReason,
): AttestationVerdict {
  return { usable, countsAsIndependent, criteria, reason };
}

/**
 * Evaluate a delivery attestation and derive its `criteria` state.
 *
 * This is the §3.3 attestation verification rules followed by the §3.4 mapping table:
 *
 * 1. No `criteriaHash` published in PaymentRequired → unusable, `verifier_absent`.
 * 2. `attesterSignature` must verify under `attester` over the RFC 8785 canonical form
 *    of `{attestationResult, attester, contentHash, criteriaHash, interactionId,
 *    requestNonce, settleTx}` → else unusable, `unverified`.
 * 3. `criteriaHash` must equal the published one → else unusable, `unverified`.
 * 4. `interactionId` must be this payment's → else unusable, `unverified`.
 * 5. `settleTx` and `requestNonce` must be this payment's → else unusable, `unverified`.
 * 6. `contentHash` must equal the hash of the delivered bytes → else unusable, `unverified`.
 * 7. An attester that is the server or `payTo` (20-byte address comparison) is usable
 *    but not independent → `verifier_absent`.
 * 8. Otherwise `attestationResult` maps: `met` → `verified`, `not-met` → `not_met`,
 *    `not-evaluated` → `verifier_absent`; anything else → `unverified`.
 *
 * @param payment - The payment-side facts (terms, identities, delivered bytes)
 * @param settlement - The response-side proof and interactionId
 * @returns The verdict: usable, independent, and the `criteria` state
 */
export async function evaluateDeliveryAttestation(
  payment: PaymentContext,
  settlement: SettlementContext,
): Promise<AttestationVerdict> {
  const proof = settlement.deliveryProof;
  const published = payment.paymentRequired?.criteriaHash;

  // 1. Criteria had to be fixed before payment.
  if (typeof published !== "string" || published.length === 0) {
    return verdict(false, false, "verifier_absent", "criteria_not_published");
  }

  // 2. The signature must hold under the key named in `attester`.
  const signed = signedObject(proof, settlement.interactionId);
  if (
    !signed ||
    !(await verifyAttesterSignature(
      proof.attester,
      proof.attesterSignature,
      getCanonicalBytes(signed),
    ))
  ) {
    return verdict(false, false, "unverified", "signature_invalid");
  }

  // 3. The proof must be about the criteria published before payment.
  if (proof.criteriaHash !== published) {
    return verdict(false, false, "unverified", "criteria_hash_mismatch");
  }

  // 4. The response's interactionId must be this payment's.
  if (settlement.interactionId !== payment.interactionId) {
    return verdict(false, false, "unverified", "interaction_mismatch");
  }

  // 5. The payment ↔ request binding must be this payment's.
  if (proof.settleTx !== payment.settleTx) {
    return verdict(false, false, "unverified", "settle_tx_mismatch");
  }
  if (proof.requestNonce !== payment.requestNonce) {
    return verdict(false, false, "unverified", "request_nonce_mismatch");
  }

  // 6. The proof must be about the delivered bytes.
  const deliveredHash = await sha256Hex(toBytes(payment.deliveredBody));
  if (proof.contentHash.toLowerCase() !== deliveredHash.toLowerCase()) {
    return verdict(false, false, "unverified", "content_hash_mismatch");
  }

  // 7. A self-attestation is usable but nobody independent checked.
  if (
    (payment.server !== undefined && sameParty(proof.attester, payment.server)) ||
    (payment.payTo !== undefined && sameParty(proof.attester, payment.payTo))
  ) {
    return verdict(true, false, "verifier_absent", "self_attestation");
  }

  // 8. An independent, usable attestation reports its finding.
  const mapping = RESULT_TO_CRITERIA[proof.attestationResult as AttestationResult];
  if (mapping === undefined) {
    return verdict(true, true, "unverified", "attestation_result");
  }
  return verdict(true, true, mapping, "attestation_result");
}
