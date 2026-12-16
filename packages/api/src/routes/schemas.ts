import { z } from 'zod';

const b64url = z.string().regex(/^[A-Za-z0-9_-]+$/);

export const sealedBoxSchema = z.strictObject({
  v: z.literal(1),
  ct1: b64url.max(2048),
  ct2: b64url.max(64),
  iv: b64url.max(32),
  ciphertext: b64url.max(100_000),
  tag: b64url.max(32),
});
