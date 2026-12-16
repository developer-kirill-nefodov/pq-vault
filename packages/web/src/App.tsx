import { useState } from 'react';
import { useSession } from './api/session.tsx';
import { LoginScreen } from './screens/LoginScreen.tsx';
import { RecordDetails } from './screens/RecordDetails.tsx';
import { RecordForm } from './screens/RecordForm.tsx';
import { SearchScreen } from './screens/SearchScreen.tsx';

type View = { name: 'new' } | { name: 'search' } | { name: 'record'; id: string };

export function App() {
  const { user, ready, logout } = useSession();
  const [view, setView] = useState<View>({ name: 'search' });

  if (!ready) return null;

  return (
    <div className="layout">
      <header>
        <h1>PQ Vault</h1>
        {user && (
          <nav>
            <button
              type="button"
              className={view.name === 'search' ? 'active' : ''}
              onClick={() => setView({ name: 'search' })}
            >
              Search
            </button>
            <button
              type="button"
              className={view.name === 'new' ? 'active' : ''}
              onClick={() => setView({ name: 'new' })}
            >
              New record
            </button>
            <span className="hint">{user.email}</span>
            <button type="button" className="link" onClick={() => void logout()}>
              Sign out
            </button>
          </nav>
        )}
      </header>
      <main>
        {!user && <LoginScreen />}
        {user && view.name === 'new' && (
          <RecordForm onCreated={(record) => setView({ name: 'record', id: record.id })} />
        )}
        {user && view.name === 'search' && (
          <SearchScreen onOpen={(id) => setView({ name: 'record', id })} />
        )}
        {user && view.name === 'record' && <RecordDetails id={view.id} />}
      </main>
    </div>
  );
}
