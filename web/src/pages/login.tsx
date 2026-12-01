import { useEffect, useRef, useState } from 'react';
import { DefaultMessage, Login } from '@ory/elements-react/theme';
import type { OryMessageContentProps } from '@ory/elements-react';
import '@ory/elements-react/theme/styles.css';
import '../theme/tokens.css';
import '../theme/components.css';
import './login.css';
import type { ComponentProps, PropsWithChildren } from 'react';
import { flowID, loginFetch, readFlow, startFlow } from '../auth/login-boundary';
import { LoginArt } from '../components/login-art';

type LoginFlow = ComponentProps<typeof Login>['flow'];

function LoginHeader() {
  return <header className="sy-login-heading"><span className="sy-login-eyebrow">Switchyard</span><h1>登录</h1></header>;
}
function LoginCard({ children }: PropsWithChildren) {
  return <div className="ory-elements"><section className="sy-login-form-wrap">{children}</section></div>;
}
function LoginMessage({ message }: OryMessageContentProps) {
  return <div className={message.type === 'error' ? 'sy-login__error' : undefined} role={message.type === 'error' ? 'alert' : 'status'}><DefaultMessage message={message} /></div>;
}
function LoginFrame({ children }: PropsWithChildren) {
  return <main className="login-page sy-login-split">
    <LoginArt />
    <section className="sy-login-stage" aria-label="登录表单">{children}</section>
  </main>;
}

export default function LoginPage() {
  const [flow, setFlow] = useState<LoginFlow | null>(null);
  const [error, setError] = useState('');
  const requests = useRef<AbortController | null>(null);
  useEffect(() => {
    let live = true;
    const controller = new AbortController();
    requests.current = controller;
    const cleanup = () => { live = false; controller.abort(); if (requests.current === controller) requests.current = null; };
    if (location.search === '?completed=1') { location.replace('/subjects'); return cleanup; }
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
  if (error) return <LoginFrame><LoginCard><LoginHeader /><p className="sy-login__error" role="alert">{error}</p><a className="sy-login__retry" href="/login">重新加载</a></LoginCard></LoginFrame>;
  if (!flow) return <LoginFrame><LoginCard><LoginHeader /><p role="status">正在加载登录页面…</p></LoginCard></LoginFrame>;
  const origin = location.origin;
  const local = `${origin}/login`;
  return <LoginFrame><Login flow={flow} components={{ Card: { Root: LoginCard, Header: LoginHeader }, Message: { Content: LoginMessage } }} config={{
    sdk: { url: origin, options: { fetchApi: loginFetch(flow.id, origin, fetch, requests.current?.signal) } },
    intl: { locale: 'zh', customTranslations: { zh: {
      'identities.messages.1070004': '账号',
      'identities.messages.1010022': '登录',
      'identities.messages.4000006': '账号或密码不正确，请重试。',
      'input.placeholder': '请输入{placeholder}',
    } } },
    project: { name: 'Switchyard', default_redirect_url: local, error_ui_url: local, login_ui_url: local,
      recovery_enabled: false, recovery_ui_url: local, registration_enabled: false, registration_ui_url: local,
      settings_ui_url: local, verification_enabled: false, verification_ui_url: local, hide_ory_branding: true },
  }} onError={() => setError('登录服务不可用，请稍后重试。')} /></LoginFrame>;
}
