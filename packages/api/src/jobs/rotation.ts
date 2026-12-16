import { Queue, QueueEvents, Worker, type ConnectionOptions, type Job } from 'bullmq';
import type { KeysService } from '../services/keys.service.ts';
import type { RecordsService } from '../services/records.service.ts';
import type { RecordsRepo } from '../repos/records.repo.ts';

export const ROTATION_QUEUE = 'key-rotation';
export const ROTATION_BATCH_SIZE = 500;

export interface RotationJobData {
  userId: string;
  toVersion: number;
}

export interface RotationProgress {
  processed: number;
  total: number;
}

interface RotationDeps {
  keys: KeysService;
  records: RecordsService;
  recordsRepo: RecordsRepo;
}

/**
 * Re-encrypts a user's records to `toVersion` in batches. Idempotent: it only selects records
 * below the target version and each update is conditional on the version it was read with.
 */
export async function reencryptRecords(
  { userId, toVersion }: RotationJobData,
  { keys, records, recordsRepo }: RotationDeps,
  onProgress: (progress: RotationProgress) => Promise<void> = async () => undefined,
): Promise<RotationProgress> {
  const dek = await keys.getVersion(userId, toVersion);
  const total = await recordsRepo.countBelowVersion(userId, toVersion);
  let processed = 0;
  await onProgress({ processed, total });

  for (;;) {
    const batch = await recordsRepo.findBelowVersion(userId, toVersion, ROTATION_BATCH_SIZE);
    if (batch.length === 0) break;
    const updates = await Promise.all(
      batch.map(async (doc) => ({
        id: doc._id,
        fromVersion: doc.keyVersion,
        toVersion,
        fields: await records.encrypt(doc, await records.decrypt(doc), toVersion, dek),
      })),
    );
    await recordsRepo.replaceEncrypted(updates);
    processed += batch.length;
    await onProgress({ processed, total: Math.max(total, processed) });
  }
  return { processed, total: Math.max(total, processed) };
}

export class RotationJobs {
  private readonly queue: Queue<RotationJobData>;
  private readonly events: QueueEvents;
  private readonly worker: Worker<RotationJobData, RotationProgress>;

  constructor(connection: ConnectionOptions, prefix: string, deps: RotationDeps) {
    const options = { connection, prefix: `${prefix}bull` };
    this.queue = new Queue(ROTATION_QUEUE, options);
    this.events = new QueueEvents(ROTATION_QUEUE, options);
    this.worker = new Worker(
      ROTATION_QUEUE,
      (job: Job<RotationJobData>) =>
        reencryptRecords(job.data, deps, (progress) => job.updateProgress({ ...progress })),
      { ...options, concurrency: 1 },
    );
  }

  async enqueue(data: RotationJobData): Promise<string> {
    const job = await this.queue.add('reencrypt', data, {
      jobId: `${data.userId}-v${data.toVersion}`,
      attempts: 5,
      backoff: { type: 'exponential', delay: 1000 },
      removeOnComplete: { age: 24 * 3600 },
      removeOnFail: { age: 7 * 24 * 3600 },
    });
    if (!job.id) throw new Error('Rotation job was not created');
    return job.id;
  }

  async status(jobId: string) {
    const job = await this.queue.getJob(jobId);
    if (!job) return null;
    return { id: jobId, state: await job.getState(), progress: job.progress, data: job.data };
  }

  async waitFor(jobId: string, timeoutMs = 30_000): Promise<RotationProgress> {
    const job = await this.queue.getJob(jobId);
    if (!job) throw new Error(`Job ${jobId} not found`);
    return job.waitUntilFinished(this.events, timeoutMs);
  }

  async close(): Promise<void> {
    await this.worker.close();
    await this.events.close();
    await this.queue.close();
  }
}
