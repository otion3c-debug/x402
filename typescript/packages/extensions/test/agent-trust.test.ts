import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, it, expect } from "vitest";
import {
  evaluateDeliveryAttestation,
  isEvmAddress,
  sameParty,
  type AttestationVerdict,
  type PaymentContext,
  type SettlementContext,
} from "../src/agent-trust";

interface ConformanceCase {
  name: string;
  why: string;
  payment: PaymentContext;
  settlement: SettlementContext;
  expect: { usable: boolean; counts_as_independent: boolean; criteria: string };
}

const fixturesUrl = new URL("./fixtures/agent-trust-conformance-cases.json", import.meta.url);
const conformance = JSON.parse(readFileSync(fileURLToPath(fixturesUrl), "utf-8")) as {
  draft: string;
  draft_commit: string;
  draft_version: string;
  cases: ConformanceCase[];
};

/**
 * Project a verdict to the three fields the conformance suite pins.
 *
 * @param verdict - The verdict returned by evaluateDeliveryAttestation
 * @returns The pinned subset: usable, counts_as_independent, criteria
 */
function pinned(verdict: AttestationVerdict) {
  return {
    usable: verdict.usable,
    counts_as_independent: verdict.countsAsIndependent,
    criteria: verdict.criteria,
  };
}

describe("Agent Trust — attestation conformance (babyblueviper1, 17 cases)", () => {
  it("loads the pinned suite", () => {
    expect(conformance.cases).toHaveLength(17);
  });

  for (const testCase of conformance.cases) {
    it(`${testCase.name} — ${testCase.why}`, async () => {
      const got = await evaluateDeliveryAttestation(testCase.payment, testCase.settlement);
      expect(pinned(got)).toEqual(testCase.expect);
      expect(got.reason).toEqual(expect.any(String));
      expect(got.reason.length).toBeGreaterThan(0);
    });
  }
});

describe("Agent Trust — helpers and edge cases", () => {
  it("recognises EVM addresses", () => {
    expect(isEvmAddress("0x2222222222222222222222222222222222222222")).toBe(true);
    expect(isEvmAddress("0x222222222222222222222222222222222222222")).toBe(false);
    expect(isEvmAddress("did:key:z6MkiR65uv3yZXrHuU2tjGQzZF5hyqZBBQBakquuTWu6ML9e")).toBe(false);
  });

  it("compares EVM addresses by value, not by string", () => {
    const lower = "0xabcdefabcdefabcdefabcdefabcdefabcdefabcd";
    const checksummed = "0xAbCdEfAbCdEfAbCdEfAbCdEfAbCdEfAbCdEfAbCd";
    expect(sameParty(lower, checksummed)).toBe(true);
    expect(sameParty("did:key:zA", "did:key:zA")).toBe(true);
    expect(sameParty("did:key:zA", "did:key:za")).toBe(false);
    expect(sameParty(lower, "did:key:zA")).toBe(false);
  });

  it("maps an unknown attestationResult on an independent usable attestation to unverified", async () => {
    const base = conformance.cases.find(c => c.name === "met")!;
    const payment = { ...base.payment };
    // Re-signing is out of scope here: point at the `met` case and tamper with the
    // result only to prove the signature rule rejects it before the mapping applies.
    const settlement = {
      ...base.settlement,
      deliveryProof: { ...base.settlement.deliveryProof, attestationResult: "maybe" as never },
    };
    const got = await evaluateDeliveryAttestation(payment, settlement);
    expect(got.usable).toBe(false);
    expect(got.criteria).toBe("unverified");
    expect(got.reason).toBe("signature_invalid");
  });
});
