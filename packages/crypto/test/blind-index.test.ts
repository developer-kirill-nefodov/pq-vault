import { describe, expect, it } from 'vitest';
import { blindIndex, deriveBlindKey, randomBytes } from '../src/index.ts';

describe('blind index', () => {
  it('is deterministic and ignores case and whitespace', async () => {
    const key = await deriveBlindKey(randomBytes(32), 'user-1');
    expect(await blindIndex(key, 'mrn 0042')).toBe(await blindIndex(key, ' MRN0042 '));
    expect(await blindIndex(key, 'MRN0042')).not.toBe(await blindIndex(key, 'MRN0043'));
  });

  it('differs per user and does not contain the plaintext', async () => {
    const master = randomBytes(32);
    const a = await blindIndex(await deriveBlindKey(master, 'user-1'), 'MRN0042');
    const b = await blindIndex(await deriveBlindKey(master, 'user-2'), 'MRN0042');
    expect(a).not.toBe(b);
    expect(a).not.toContain('MRN0042');
  });
});
