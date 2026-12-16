import { buildApp } from './app.ts';
import { loadConfig } from './config.ts';
import { createContainer } from './container.ts';

const config = loadConfig();
const container = await createContainer(config);
const app = await buildApp(container, { logger: { level: config.logLevel } });

for (const signal of ['SIGINT', 'SIGTERM'] as const) {
  process.once(signal, async () => {
    await app.close();
    await container.close();
    process.exit(0);
  });
}

await app.listen({ host: config.host, port: config.port });
