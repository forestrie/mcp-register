/**
 * Child-grant construction, the parent check, the register-grant body and
 * completion, over bytes.
 */
import { createHash } from "node:crypto";
import { decodeCborDeterministic, decodeCoseSign1 } from "@forestrie/encoding";
import { grantPayloadInnerHash } from "@forestrie/grant-builder";
import {
  decodeForestrieGrantCose,
  grantCommitmentHashFromGrant,
  grantFieldsInnerHash,
} from "@forestrie/receipt-verify";
import { describe, expect, it } from "vitest";
import { GrantError, inspectGrant } from "../../src/core/grant.js";
import {
  completeGrant,
  grantContent,
  issueChildGrant,
  parentGrantProblems,
  registerGrantBody,
} from "../../src/core/issue.js";
import { toHex } from "../../src/core/hex.js";
import {
  authorityGrantPath,
  freeAuthorityGrantPath,
  pg,
  pgSigner,
} from "../net/paid-grant-fixture.js";
import { grantPath, logKeyXY, wp } from "../net/write-path-fixture.js";
import { readFileSync } from "node:fs";

const read = (p: string) => new Uint8Array(readFileSync(p));

describe("issueChildGrant", () => {
  const base = {
    logId: pg.childLogId,
    ownerLogId: pg.authorityLogId,
    grantData: logKeyXY,
    maxHeight: 8,
  };

  it.each([
    ["a non-UUID log id", { logId: "nope" }],
    ["a self-owned log", { logId: pg.authorityLogId }],
    ["a 20-byte key", { grantData: new Uint8Array(20) }],
    ["maxHeight 0", { maxHeight: 0 }],
    ["a fractional maxHeight", { maxHeight: 1.5 }],
  ])("refuses %s", async (_what, over) => {
    await expect(
      issueChildGrant({ ...base, ...over }, await pgSigner()),
    ).rejects.toBeInstanceOf(GrantError);
  });

  it("refuses a signer that does not return r‖s", async () => {
    const signer = {
      ...(await pgSigner()),
      sign: async () => new Uint8Array(70),
    };
    await expect(issueChildGrant(base, signer)).rejects.toThrow(/64-byte r‖s/);
  });
});

describe("parentGrantProblems", () => {
  it("accepts the requester's authority grant for its own key", async () => {
    const xy = await (await pgSigner()).publicKeyXY();
    const view = await inspectGrant(read(authorityGrantPath));
    expect(view).toMatchObject({ authLog: true, requiresChildPayment: true });
    expect(parentGrantProblems(view, xy)).toEqual([]);
    expect(
      (await inspectGrant(read(freeAuthorityGrantPath))).requiresChildPayment,
    ).toBe(false);
  });

  it("refuses another key and a data-log grant", async () => {
    const view = await inspectGrant(read(authorityGrantPath));
    expect(parentGrantProblems(view, logKeyXY).join()).toMatch(
      /different key/,
    );
    const xy = await (await pgSigner()).publicKeyXY();
    expect(
      parentGrantProblems(await inspectGrant(read(grantPath)), xy).join(),
    ).toMatch(/not an authority-log grant/);
  });
});

describe("grantContent", () => {
  it("is the same for two signatures of one grant", async () => {
    const input = {
      logId: pg.childLogId,
      ownerLogId: pg.authorityLogId,
      grantData: logKeyXY,
      maxHeight: 8,
    };
    const a = await issueChildGrant(input, await pgSigner());
    const b = await issueChildGrant(input, await pgSigner());
    expect(toHex(a.grant)).not.toBe(toHex(b.grant));
    expect(toHex(grantContent(a.grant))).toBe(toHex(grantContent(b.grant)));
    expect(toHex(grantContent(a.grant))).toBe(toHex(a.grantPayload));
  });

  it("refuses bytes that are not a grant", () => {
    expect(() => grantContent(new Uint8Array([1, 2, 3]))).toThrow(GrantError);
  });
});

describe("registerGrantBody and completeGrant", () => {
  it("puts the parent in a canonical CBOR map under parentGrant", () => {
    const parent = read(authorityGrantPath);
    const body = decodeCborDeterministic(registerGrantBody(parent)) as Map<
      string,
      Uint8Array
    >;
    expect([...body.keys()]).toEqual(["parentGrant"]);
    expect(toHex(body.get("parentGrant")!)).toBe(toHex(parent));
  });

  it("merges the one receipt into the array at 394, and nothing else", async () => {
    const grant = wp("grant.cose");
    const receipt = new Uint8Array([0xd2, 0x84, 0x40, 0xa0, 0xf6, 0x40]);
    const completed = completeGrant(grant, receipt);
    const before = decodeCoseSign1(grant)!;
    const after = decodeCoseSign1(completed)!;
    // The signature, payload and protected header are untouched: not re-signed.
    expect(toHex(after.signature)).toBe(toHex(before.signature));
    expect(toHex(after.payloadBstr)).toBe(toHex(before.payloadBstr));
    expect(toHex(after.protectedBstr)).toBe(toHex(before.protectedBstr));
    const unprotected = after.unprotected as Map<number, unknown>;
    expect([...unprotected.keys()].sort((x, y) => x - y)).toEqual([
      -65538, 394,
    ]);
    const receipts = unprotected.get(394) as Uint8Array[];
    expect(receipts).toHaveLength(1);
    expect(toHex(receipts[0]!)).toBe(toHex(receipt));
    // The decoder canopy's own admission uses reads it back.
    const decoded = await decodeForestrieGrantCose(completed);
    expect(decoded.receipts.map(toHex)).toEqual([toHex(receipt)]);
  });

  it("a minted grant's payload is its inner hash, which is the leaf it commits (D3)", async () => {
    const issued = await issueChildGrant(
      {
        logId: pg.childLogId,
        ownerLogId: pg.authorityLogId,
        grantData: logKeyXY,
        maxHeight: 8,
      },
      await pgSigner(),
    );
    const sign1 = decodeCoseSign1(issued.grant)!;
    // The verifier's own form of the inner hash, over the -65538 fields.
    expect(toHex(sign1.payloadBstr)).toBe(
      toHex(await grantFieldsInnerHash(issued.grantPayload)),
    );
    // grant-builder 0.6.0's, which is what signs a grant for the CLI.
    expect(toHex(sign1.payloadBstr)).toBe(
      toHex(grantPayloadInnerHash(issued.grantPayload)),
    );
    // The retired -00 form signed SHA-256 of the grant CBOR, which matches no leaf.
    expect(toHex(sign1.payloadBstr)).not.toBe(
      createHash("sha256").update(issued.grantPayload).digest("hex"),
    );
    expect((sign1.unprotected as Map<number, unknown>).has(-65537)).toBe(
      false,
    );
    // And it is the entry-digest a verifier computes for this grant, the
    // value its leaf commits: decode the minted grant as canopy's admission
    // does and hash it the way verifyGrantReceipt does.
    const decoded = await decodeForestrieGrantCose(issued.grant);
    expect(toHex(sign1.payloadBstr)).toBe(
      toHex(await grantCommitmentHashFromGrant(decoded.grant)),
    );
  });
});
