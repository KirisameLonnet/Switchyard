import { useEffect, useRef, useState } from 'react';
import { Login } from '@ory/elements-react/theme';
import '@ory/elements-react/theme/styles.css';
import './login.css';
import type { ComponentProps } from 'react';
import { flowID, loginFetch, readFlow, startFlow } from '../auth/login-boundary';

type LoginFlow = ComponentProps<typeof Login>['flow'];

export default function LoginPage() {
  const [flow, setFlow] = useState<LoginFlow | null>(null);
  const [error, setError] = useState('');
  const [completed, setCompleted] = useState(false);
  const requests = useRef<AbortController | null>(null);
  useEffect(() => {
    let live = true;
    const controller = new AbortController();
    requests.current = controller;
    const cleanup = () => { live = false; controller.abort(); if (requests.current === controller) requests.current = null; };
    if (location.search === '?completed=1') { setCompleted(true); return cleanup; }
    try {
      const id = flowID(location.search);
      const pending = id ? readFlow(id, location.origin, fetch, controller.signal) : startFlow(location.origin, fetch, controller.signal);
      pending.then(value => {
        if (!live) return;
        const next = value as LoginFlow;
        if (!id) history.replaceState(null, '', `/login?flow=${encodeURIComponent(next.id)}`);
        setFlow(next);
      }).catch(() => { if (live) setError('登录服务不可用，请稍后重试。'); });
    } catch { setError('登录请求无效。'); }
    return cleanup;
  }, []);
  if (completed) return <main className="login-page"><p>控制台暂不可用。</p></main>;
  if (error) return <main className="login-page" role="alert">{error}</main>;
  if (!flow) return <main className="login-page">正在加载登录页面…</main>;
  const origin = location.origin;
  const local = `${origin}/login`;
  return <main className="login-page"><Login flow={flow} config={{
    sdk: { url: origin, options: { fetchApi: loginFetch(flow.id, origin, fetch, requests.current?.signal) } },
    intl: { locale: 'zh', customTranslations: { zh: {
      'identities.messages.1070004': '账号',
      'identities.messages.1010022': '登录',
    } } },
    project: { name: 'Switchyard', default_redirect_url: local, error_ui_url: local, login_ui_url: local,
      recovery_enabled: false, recovery_ui_url: local, registration_enabled: false, registration_ui_url: local,
      settings_ui_url: local, verification_enabled: false, verification_ui_url: local, hide_ory_branding: true },
  }} onError={() => setError('登录服务不可用，请稍后重试。')} /></main>;
}
