import React, { useEffect, useState } from 'react';
import { createRoot } from 'react-dom/client';

async function csrfHeaders() {
  const response = await fetch('/api/csrf');
  if (!response.ok) throw new Error('csrf');
  const csrf = await response.json();
  return { [csrf.headerName]: csrf.token };
}

let pendingLoginCheck;

function checkLoginStatus() {
  if (!pendingLoginCheck) {
    pendingLoginCheck = (async () => {
      const response = await fetch('/api/auth/refresh', { method: 'POST', headers: await csrfHeaders() });
      if (response.status === 401) return 'signed-out';
      if (!response.ok) throw new Error('refresh');
      const { accessToken } = await response.json();
      const me = await fetch('/api/me', { headers: { Authorization: `Bearer ${accessToken}` } });
      if (!me.ok) throw new Error('profile');
      return 'signed-in';
    })().finally(() => { pendingLoginCheck = undefined; });
  }
  return pendingLoginCheck;
}

function App() {
  const [status, setStatus] = useState('loading');

  useEffect(() => {
    let cancelled = false;
    checkLoginStatus()
      .then((nextStatus) => { if (!cancelled) setStatus(nextStatus); })
      .catch(() => { if (!cancelled) setStatus('error'); });
    return () => { cancelled = true; };
  }, []);

  async function logout() {
    try {
      const response = await fetch('/api/auth/logout', { method: 'POST', headers: await csrfHeaders() });
      if (!response.ok) throw new Error('logout');
      setStatus('signed-out');
    } catch {
      setStatus('error');
    }
  }

  return (
    <main>
      <h1>모아워</h1>
      <p>친구들과 각자의 계획을 나누고, 함께 집중해요.</p>
      {new URLSearchParams(window.location.search).get('login') === 'failed' &&
        <p role="alert">로그인에 실패했어요. 다시 시도해 주세요.</p>}
      {status === 'loading' && <p>로그인 상태를 확인하고 있어요.</p>}
      {status === 'signed-out' && <a href="/oauth2/authorization/kakao">카카오 계정으로 시작하기</a>}
      {status === 'signed-in' && <><p>로그인했어요.</p><button onClick={logout}>로그아웃</button></>}
      {status === 'error' && <p role="alert">처리하지 못했어요. 잠시 후 다시 시도해 주세요.</p>}
    </main>
  );
}

createRoot(document.getElementById('root')).render(
  <React.StrictMode><App /></React.StrictMode>,
);
