import nodeCrypto from 'node:crypto';
import { ed25519, x25519 } from '@noble/curves/ed25519.js';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';
import { generateKemKeyPair, randomBytes, unwrapDek, wrapDek } from '../src/index.ts';

const BUDGET_MS = Number(process.env.BENCH_MS ?? 400);

async function measure(fn: () => unknown): Promise<string> {
  for (let i = 0; i < 5; i++) await fn();
  let ops = 0;
  const start = performance.now();
  while (performance.now() - start < BUDGET_MS) {
    await fn();
    ops++;
  }
  const perOp = (performance.now() - start) / ops;
  return perOp < 1 ? `${(perOp * 1000).toFixed(0)} us` : `${perOp.toFixed(2)} ms`;
}

const message = randomBytes(64);
const xA = x25519.utils.randomSecretKey();
const xB = x25519.getPublicKey(x25519.utils.randomSecretKey());
const kem = ml_kem768.keygen();
const kemCt = ml_kem768.encapsulate(kem.publicKey).cipherText;
const edSk = ed25519.utils.randomSecretKey();
const edPk = ed25519.getPublicKey(edSk);
const edSig = ed25519.sign(message, edSk);
const dsa = ml_dsa65.keygen();
const dsaSig = ml_dsa65.sign(message, dsa.secretKey);
const nativeX1 = nodeCrypto.generateKeyPairSync('x25519');
const nativeX2 = nodeCrypto.generateKeyPairSync('x25519');
const nativeEd = nodeCrypto.generateKeyPairSync('ed25519');
const nativeEdSig = nodeCrypto.sign(null, message, nativeEd.privateKey);
const nativeKem = nodeCrypto.generateKeyPairSync('ml-kem-768');
const nativeKemCt = nodeCrypto.encapsulate(nativeKem.publicKey).ciphertext;
const nativeDsa = nodeCrypto.generateKeyPairSync('ml-dsa-65');
const nativeDsaSig = nodeCrypto.sign(null, message, nativeDsa.privateKey);
const hybrid = generateKemKeyPair();
const dek = randomBytes(32);
const wrapped = await wrapDek(hybrid.publicKey, dek, 'user', 1);

const sizes = [
  ['X25519', 32, 32, '32 (ephemeral pk)', '-'],
  ['ML-KEM-768', kem.publicKey.length, kem.secretKey.length, kemCt.length, '-'],
  ['Ed25519', edPk.length, 32, '-', edSig.length],
  ['ML-DSA-65', dsa.publicKey.length, dsa.secretKey.length, '-', dsaSig.length],
];

const speed: [string, string, string, string][] = [
  [
    'X25519 shared secret',
    'noble / native',
    await measure(() => x25519.getSharedSecret(xA, xB)),
    await measure(() =>
      nodeCrypto.diffieHellman({ privateKey: nativeX1.privateKey, publicKey: nativeX2.publicKey }),
    ),
  ],
  [
    'ML-KEM-768 encapsulate',
    'noble / native',
    await measure(() => ml_kem768.encapsulate(kem.publicKey)),
    await measure(() => nodeCrypto.encapsulate(nativeKem.publicKey)),
  ],
  [
    'ML-KEM-768 decapsulate',
    'noble / native',
    await measure(() => ml_kem768.decapsulate(kemCt, kem.secretKey)),
    await measure(() => nodeCrypto.decapsulate(nativeKem.privateKey, nativeKemCt)),
  ],
  [
    'Ed25519 sign',
    'noble / native',
    await measure(() => ed25519.sign(message, edSk)),
    await measure(() => nodeCrypto.sign(null, message, nativeEd.privateKey)),
  ],
  [
    'Ed25519 verify',
    'noble / native',
    await measure(() => ed25519.verify(edSig, message, edPk)),
    await measure(() => nodeCrypto.verify(null, message, nativeEd.publicKey, nativeEdSig)),
  ],
  [
    'ML-DSA-65 sign',
    'noble / native',
    await measure(() => ml_dsa65.sign(message, dsa.secretKey)),
    await measure(() => nodeCrypto.sign(null, message, nativeDsa.privateKey)),
  ],
  [
    'ML-DSA-65 verify',
    'noble / native',
    await measure(() => ml_dsa65.verify(dsaSig, message, dsa.publicKey)),
    await measure(() => nodeCrypto.verify(null, message, nativeDsa.publicKey, nativeDsaSig)),
  ],
  [
    'Hybrid DEK wrap',
    'noble + WebCrypto',
    await measure(() => wrapDek(hybrid.publicKey, dek, 'user', 1)),
    '-',
  ],
  [
    'Hybrid DEK unwrap',
    'noble + WebCrypto',
    await measure(() => unwrapDek(hybrid.secretKey, wrapped, 'user', 1)),
    '-',
  ],
];

console.log(`Node ${process.version}, OpenSSL ${process.versions.openssl}, ${process.arch}\n`);
console.log('| Algorithm | Public key | Secret key | Ciphertext | Signature |');
console.log('| --- | --- | --- | --- | --- |');
for (const row of sizes) console.log(`| ${row.join(' | ')} |`);
console.log('\n| Operation | Implementation | noble (JS) | native (OpenSSL) |');
console.log('| --- | --- | --- | --- |');
for (const row of speed) console.log(`| ${row.join(' | ')} |`);
