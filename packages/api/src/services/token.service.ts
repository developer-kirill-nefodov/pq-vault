import {
  concatBytes,
  hkdf,
  signingKeyPairFromSeeds,
  signToken,
  toBase64Url,
  verifyToken,
  type SigningKeyPair,
} from '@pq-vault/crypto';
import { z } from 'zod';
import type { AccessTokenService, Principal } from '../http/auth.ts';

export const ACCESS_TOKEN_TTL_SECONDS = 300;

const claimsSchema = z.object({
  sub: z.string().regex(/^[a-f0-9]{24}$/),
  role: z.enum(['user', 'admin']),
  iat: z.number().int(),
  exp: z.number().int(),
  jti: z.string(),
});

/** Issues and verifies 5 minute access tokens signed with Ed25519 and ML-DSA-65 keys derived from the master key. */
export class HybridAccessTokenService implements AccessTokenService {
  private readonly keyPair: SigningKeyPair;
  private readonly kid: string;
  private readonly now: () => number;

  private constructor(keyPair: SigningKeyPair, kid: string, now: () => number) {
    this.keyPair = keyPair;
    this.kid = kid;
    this.now = now;
  }

  static async create(
    masterKey: Uint8Array,
    now: () => number = Date.now,
  ): Promise<HybridAccessTokenService> {
    const keyPair = signingKeyPairFromSeeds(
      await hkdf({ ikm: masterKey, info: 'pq-vault/token/ed25519/v1' }),
      await hkdf({ ikm: masterKey, info: 'pq-vault/token/ml-dsa-65/v1' }),
    );
    const digest = await crypto.subtle.digest(
      'SHA-256',
      concatBytes(keyPair.publicKey.ed25519, keyPair.publicKey.mldsa),
    );
    return new HybridAccessTokenService(
      keyPair,
      toBase64Url(new Uint8Array(digest).slice(0, 12)),
      now,
    );
  }

  async issue({ userId, role }: Principal): Promise<string> {
    const iat = Math.floor(this.now() / 1000);
    const jti = toBase64Url(crypto.getRandomValues(new Uint8Array(12)));
    return signToken(
      { sub: userId, role, iat, exp: iat + ACCESS_TOKEN_TTL_SECONDS, jti },
      this.keyPair,
      this.kid,
    );
  }

  async verify(token: string): Promise<Principal> {
    const payload = verifyToken(token, (kid) =>
      kid === this.kid ? this.keyPair.publicKey : undefined,
    );
    const claims = claimsSchema.parse(payload);
    if (claims.exp <= Math.floor(this.now() / 1000)) throw new Error('Token expired');
    return { userId: claims.sub, role: claims.role };
  }
}
