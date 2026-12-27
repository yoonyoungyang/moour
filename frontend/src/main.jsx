import React, { useEffect, useState } from 'react';
import { createRoot } from 'react-dom/client';

function App() {
  const [status, setStatus] = useState('loading');
  useEffect(() => {
    fetch('/api/me')
      .then((response) => {
        if (response.ok) setStatus('signed-in');
        else if (response.status === 401) setStatus('signed-out');
        else setStatus('error');
      })
      .catch(() => setStatus('error'));
  }, []);

  async function logout() {
    try {
      const response = await fetch('/api/csrf');
      if (!response.ok) throw new Error();
      const csrf = await response.json();
      const result = await fetch('/api/logout', {
        method: 'POST',
        headers: { [csrf.headerName]: csrf.token },
      });
      if (!result.ok) throw new Error();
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
      {status === 'error' && <p role="alert">서버에 연결하지 못했어요. 잠시 후 다시 시도해 주세요.</p>}
    </main>
  );
}

createRoot(document.getElementById('root')).render(
  <React.StrictMode><App /></React.StrictMode>,
);
