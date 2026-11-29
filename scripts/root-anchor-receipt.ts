import { createHash } from 'node:crypto';

export interface AnchorEntry {
  algorithm: number;
  digest: string;
  digestType: number;
  id: string;
  keyTag: number;
  validFrom: string;
  validUntil?: string;
}
export function anchorSetSha256(anchors: readonly AnchorEntry[]): string {
  const entries = anchors
    .map(({ algorithm, digest, digestType, id, keyTag, validFrom, validUntil }) => ({
      algorithm,
      digest,
      digestType,
      id,
      keyTag,
      validFrom,
      ...(validUntil === undefined ? {} : { validUntil }),
    }))
    .sort((a, b) => a.keyTag - b.keyTag);
  return createHash('sha256').update(JSON.stringify(entries)).digest('hex');
}
