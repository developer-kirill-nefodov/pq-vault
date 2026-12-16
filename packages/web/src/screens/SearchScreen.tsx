import { useQuery } from '@tanstack/react-query';
import { useState, type FormEvent } from 'react';
import { searchRecords } from '../api/records.ts';

export function SearchScreen({ onOpen }: { onOpen(id: string): void }) {
  const [input, setInput] = useState('');
  const [mrn, setMrn] = useState('');
  const results = useQuery({
    queryKey: ['search', mrn],
    queryFn: () => searchRecords(mrn),
    enabled: mrn !== '',
  });

  function onSubmit(event: FormEvent) {
    event.preventDefault();
    setMrn(input.trim());
  }

  return (
    <section className="card">
      <h2>Search by MRN</h2>
      <form className="row" onSubmit={onSubmit}>
        <input
          aria-label="MRN"
          placeholder="MRN-0042"
          required
          value={input}
          onChange={(e) => setInput(e.target.value)}
        />
        <button type="submit">Search</button>
      </form>
      {results.error && <p className="error">{results.error.message}</p>}
      {results.data?.length === 0 && <p className="hint">No records found.</p>}
      <ul className="results">
        {results.data?.map((record) => (
          <li key={record.id}>
            <button type="button" className="link" onClick={() => onOpen(record.id)}>
              {record.mrn}: {record.diagnosis}
            </button>
            <span className="hint">{new Date(record.createdAt).toLocaleDateString()}</span>
          </li>
        ))}
      </ul>
    </section>
  );
}
