import react from '@vitejs/plugin-react';
import { defineConfig } from 'vitest/config';

const target = process.env.API_URL ?? 'https://localhost:3000';
const proxy = Object.fromEntries(
  ['/auth', '/records', '/kms', '/admin', '/health'].map((path) => [
    path,
    { target, secure: false },
  ]),
);

export default defineConfig({
  plugins: [react()],
  server: { port: 5173, proxy },
  test: { name: 'web', environment: 'node' },
});
