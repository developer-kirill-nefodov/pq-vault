import { readFileSync } from 'node:fs';
import type { SecureContextOptions, TlsOptions } from 'node:tls';

export const TLS_GROUPS = 'X25519MLKEM768:X25519';

/** TLS 1.3 only, hybrid post-quantum key exchange preferred, classical X25519 as fallback. */
export function httpsOptions(files: {
  certFile: string;
  keyFile: string;
}): TlsOptions & SecureContextOptions {
  return {
    cert: readFileSync(files.certFile),
    key: readFileSync(files.keyFile),
    minVersion: 'TLSv1.3',
    maxVersion: 'TLSv1.3',
    ecdhCurve: TLS_GROUPS,
  };
}
