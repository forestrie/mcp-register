/**
 * Building a draft -01 receipt of inclusion at run time (protocol ADR-0072
 * D1, D10): a two-leaf log, the entry under test at node 1, a one-element
 * path to the peak at node 2, and a low-s ES256 signature over that peak.
 * Nothing here is committed evidence. Ported from `@forestrie/mcp-verify`'s
 * `test/core/receipt-01.ts`, which has the longer explanation.
 */
import {
  COSE_LABEL_VDS,
  VDS_MMR_CONSISTENCY,
  encodeCborDeterministic,
  encodeSigStructure,
} from "@forestrie/encoding";
import { normalizeEs256SignatureLowS } from "@forestrie/delegation-cose";
import { includedRootChecked, leafValue } from "@forestrie/merklelog";
import type { Hasher } from "@forestrie/merklelog";
import type { Es256Signer } from "../../src/core/signer.js";
import {
  encodeInclusionReceipt,
  encodeTsLeafData,
} from "@forestrie/receipt-verify";

class SubtleHasher implements Hasher {
  #chunks: Uint8Array[] = [];
  reset(): void {
    this.#chunks = [];
  }
  update(data: Uint8Array): void {
    this.#chunks.push(data);
  }
  async digest(): Promise<Uint8Array> {
    let total = 0;
    for (const c of this.#chunks) total += c.length;
    const joined = new Uint8Array(total);
    let at = 0;
    for (const c of this.#chunks) {
      joined.set(c, at);
      at += c.length;
    }
    return new Uint8Array(await crypto.subtle.digest("SHA-256", joined));
  }
}

const PROTECTED_HEADER = encodeCborDeterministic(
  new Map<number, unknown>([
    [1, -7],
    [COSE_LABEL_VDS, VDS_MMR_CONSISTENCY],
  ]),
);

/** The idtimestamp the receipt's ts-leaf-data holds. */
export const RECEIPT_IDTIMESTAMP = 0x0202020202020202n;

/**
 * A receipt of inclusion for `entryDigest`, signed over its peak by
 * `signer` (this package's own ES256 signer seam).
 */
export async function receiptFor(
  entryDigest: Uint8Array,
  signer: Es256Signer,
  idtimestamp: bigint = RECEIPT_IDTIMESTAMP,
  mmrIndex: 1n | 3n = 1n,
): Promise<Uint8Array> {
  const hasher = new SubtleHasher();
  const filler = await leafValue(
    hasher,
    0n,
    encodeTsLeafData(0x0101010101010101n),
    new Uint8Array(32).fill(0xaa),
  );
  const leaf = await leafValue(
    hasher,
    mmrIndex,
    encodeTsLeafData(idtimestamp),
    entryDigest,
  );
  // Index 1 pairs with node 0 under peak 2; index 3 with node 4 under node
  // 5, then with node 2 under peak 6.
  const path = mmrIndex === 1n ? [filler] : [filler, filler];
  const peak = await includedRootChecked(hasher, mmrIndex, leaf, path);
  const signature = normalizeEs256SignatureLowS(
    await signer.sign(
      encodeSigStructure(PROTECTED_HEADER, new Uint8Array(0), peak),
    ),
  );
  return encodeInclusionReceipt({
    protectedHeader: PROTECTED_HEADER,
    extras: new Map(),
    proofs: [
      {
        mmrIndex,
        path,
        tsLeafData: encodeTsLeafData(idtimestamp),
      },
    ],
    signature,
  });
}
