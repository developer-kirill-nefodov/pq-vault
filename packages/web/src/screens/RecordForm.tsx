import { useMutation } from '@tanstack/react-query';
import { useState, type FormEvent } from 'react';
import { createRecord, type RecordView, type SensitiveFields } from '../api/records.ts';
import { useSession } from '../api/session.tsx';

const empty: SensitiveFields = { diagnosis: '', labResults: '', mrn: '' };

export function RecordForm({ onCreated }: { onCreated(record: RecordView): void }) {
  const { user } = useSession();
  const [fields, setFields] = useState(empty);
  const create = useMutation({
    mutationFn: () => {
      if (!user) throw new Error('Not signed in');
      return createRecord(user.id, fields);
    },
    onSuccess: (record) => {
      setFields(empty);
      onCreated(record);
    },
  });

  const update = (key: keyof SensitiveFields) => (value: string) =>
    setFields({ ...fields, [key]: value });

  function onSubmit(event: FormEvent) {
    event.preventDefault();
    create.mutate();
  }

  return (
    <form className="card" onSubmit={onSubmit}>
      <h2>New record</h2>
      <p className="hint">
        Fields are sealed in this browser with ML-KEM-768 + X25519 before upload.
      </p>
      <label>
        MRN
        <input
          required
          pattern="[A-Za-z0-9\-]{4,32}"
          value={fields.mrn}
          onChange={(e) => update('mrn')(e.target.value)}
        />
      </label>
      <label>
        Diagnosis
        <textarea
          required
          rows={3}
          value={fields.diagnosis}
          onChange={(e) => update('diagnosis')(e.target.value)}
        />
      </label>
      <label>
        Lab results
        <textarea
          rows={5}
          value={fields.labResults}
          onChange={(e) => update('labResults')(e.target.value)}
        />
      </label>
      {create.error && <p className="error">{create.error.message}</p>}
      <button type="submit" disabled={create.isPending}>
        {create.isPending ? 'Encrypting...' : 'Encrypt and save'}
      </button>
    </form>
  );
}
