import { useQuery } from '@tanstack/react-query';
import { getRecord } from '../api/records.ts';

export function RecordDetails({ id }: { id: string }) {
  const record = useQuery({ queryKey: ['record', id], queryFn: () => getRecord(id) });

  if (record.isPending) return <p className="card">Loading...</p>;
  if (record.error) return <p className="card error">{record.error.message}</p>;

  const { mrn, diagnosis, labResults, keyVersion, createdAt } = record.data;
  return (
    <article className="card">
      <h2>Record {mrn}</h2>
      <dl>
        <dt>Diagnosis</dt>
        <dd>{diagnosis}</dd>
        <dt>Lab results</dt>
        <dd className="pre">{labResults || 'None'}</dd>
        <dt>Created</dt>
        <dd>{new Date(createdAt).toLocaleString()}</dd>
        <dt>Key version</dt>
        <dd>v{keyVersion}</dd>
      </dl>
    </article>
  );
}
