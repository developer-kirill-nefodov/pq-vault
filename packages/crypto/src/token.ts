import { ed25519 } from '@noble/curves/ed25519.js';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { fromBase64Url, fromUtf8, toBase64Url, utf8 } from './encoding.ts';

export const TOKEN_ALGORITHM = 'Ed25519+ML-DSA-65';
const TOKEN_VERSION = 1;
const ML_DSA_CONTEXT = utf8('pq-vault/access-token/v1');
const SEED_LENGTH = 32;

export interface SigningPublicKey {
  ed25519: Uint8Array;
  mldsa: Uint8Array;
}

export interface SigningKeyPair {
  publicKey: SigningPublicKey;
  secretKey: { ed25519: Uint8Array; mldsa: Uint8Array };
}

export interface TokenHeader {
  alg: typeof TOKEN_ALGORITHM;
  kid: string;
  v: typeof TOKEN_VERSION;
}

export class TokenError extends Error {
  constructor(reason: string) {
    super(`Invalid token: ${reason}`);
    this.name = 'TokenError';
  }
}

export function signingKeyPairFromSeeds(
  ed25519Seed: Uint8Array,
  mldsaSeed: Uint8Array,
): SigningKeyPair {
  if (ed25519Seed.length !== SEED_LENGTH || mldsaSeed.length !== SEED_LENGTH)
    throw new Error('Invalid seed length');
  const mldsa = ml_dsa65.keygen(mldsaSeed);
  return {
    publicKey: { ed25519: ed25519.getPublicKey(ed25519Seed), mldsa: mldsa.publicKey },
    secretKey: { ed25519: ed25519Seed, mldsa: mldsa.secretKey },
  };
}

export function generateSigningKeyPair(): SigningKeyPair {
  return signingKeyPairFromSeeds(
    crypto.getRandomValues(new Uint8Array(SEED_LENGTH)),
    crypto.getRandomValues(new Uint8Array(SEED_LENGTH)),
  );
}

function encodeJson(value: unknown): string {
  return toBase64Url(utf8(JSON.stringify(value)));
}

function decodeJson(segment: string): unknown {
  try {
    return JSON.parse(fromUtf8(fromBase64Url(segment)));
  } catch {
    throw new TokenError('malformed segment');
  }
}

/** Signs `b64(header).b64(payload)` with both Ed25519 and ML-DSA-65; the token carries both signatures. */
export function signToken(payload: object, keyPair: SigningKeyPair, kid: string): string {
  const header: TokenHeader = { alg: TOKEN_ALGORITHM, kid, v: TOKEN_VERSION };
  const signingInput = `${encodeJson(header)}.${encodeJson(payload)}`;
  const message = utf8(signingInput);
  const sigEd = ed25519.sign(message, keyPair.secretKey.ed25519);
  const sigMlDsa = ml_dsa65.sign(message, keyPair.secretKey.mldsa, { context: ML_DSA_CONTEXT });
  return `${signingInput}.${toBase64Url(sigEd)}.${toBase64Url(sigMlDsa)}`;
}

function safeVerify(check: () => boolean): boolean {
  try {
    return check();
  } catch {
    return false;
  }
}

/** Verifies both signatures and returns the raw payload. Rejects if either signature fails. */
export function verifyToken(
  token: string,
  resolveKey: (kid: string) => SigningPublicKey | undefined,
): unknown {
  const parts = token.split('.');
  if (parts.length !== 4) throw new TokenError('wrong number of segments');
  const [headerSegment = '', payloadSegment = '', sigEdSegment = '', sigMlDsaSegment = ''] = parts;

  const header = decodeJson(headerSegment) as Partial<TokenHeader> | null;
  if (
    header?.alg !== TOKEN_ALGORITHM ||
    header.v !== TOKEN_VERSION ||
    typeof header.kid !== 'string'
  ) {
    throw new TokenError('unsupported header');
  }
  const publicKey = resolveKey(header.kid);
  if (!publicKey) throw new TokenError('unknown key id');

  let sigEd: Uint8Array;
  let sigMlDsa: Uint8Array;
  try {
    sigEd = fromBase64Url(sigEdSegment);
    sigMlDsa = fromBase64Url(sigMlDsaSegment);
  } catch {
    throw new TokenError('malformed signature');
  }
  const message = utf8(`${headerSegment}.${payloadSegment}`);
  const edValid = safeVerify(() => ed25519.verify(sigEd, message, publicKey.ed25519));
  const mlDsaValid = safeVerify(() =>
    ml_dsa65.verify(sigMlDsa, message, publicKey.mldsa, { context: ML_DSA_CONTEXT }),
  );
  if (!edValid || !mlDsaValid) throw new TokenError('bad signature');
  return decodeJson(payloadSegment);
}
