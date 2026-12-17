export declare const CTX_ROOT_SEED: string;
export declare const CTX_ID: string;
export declare const CTX_NEXT_SEED: string;
export declare const CTX_RESYNC: string;
export declare const ID_PREFIX: string;

export declare function deriveRootSeed(sharedSecret: Uint8Array, kInit: Uint8Array): Uint8Array;
export declare function deriveStep(
  seed: Uint8Array,
  timeBucketTb: number | bigint,
  counterN: number | bigint
): { id: string; nextSeed: Uint8Array };
export declare function deriveResyncProof(
  seed: Uint8Array,
  newTb: number | bigint,
  newCounter: number | bigint
): string;

export declare class DynamicIdEngine {
  claimFirstUse(kInit: Uint8Array, sharedSecret: Uint8Array): void;
  initFromSeed(seedBytes: Uint8Array): void;
  nextId(timeBucketTb: number | bigint, counterN: number | bigint): string;
  destroy(): void;
  readonly isDestroyed: boolean;
}
