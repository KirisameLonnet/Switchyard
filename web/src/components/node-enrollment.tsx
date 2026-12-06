import { SyDrawer, SySegmented, SyStepSlide } from './motion-primitives';
import { useEffect, useRef, useState } from 'react';
import { Button, Collapse, Form, Input, Space, Steps } from 'antd';
import { InfoCircleOutlined } from '@ant-design/icons';
import { SyPopconfirm as Popconfirm } from './popup-motion';
import createClient from 'openapi-fetch';
import type { components, paths } from '../api/schema.gen';
import { ControlError, controlMessage } from '../api/control';
import { InlineStateBanner } from './clear-track';

type Enrollment = components['schemas']['switchyard.v1.NodeEnrollmentView'];
type Package = components['schemas']['switchyard.v1.NodeEnrollmentPackage'];
type Request = components['schemas']['switchyard.v1.CreateNodeEnrollmentRequest'];
const api = createClient<paths>({ fetch: request => fetch(request, {
  cache: 'no-store', credentials: 'same-origin', redirect: 'error',
  signal: AbortSignal.any([request.signal, AbortSignal.timeout(10000)]),
}) });
const platforms = {
  linux: 'NODE_ENROLLMENT_PLATFORM_LINUX',
  openwrt: 'NODE_ENROLLMENT_PLATFORM_OPENWRT',
  opnsense: 'NODE_ENROLLMENT_PLATFORM_OPNSENSE',
} as const;
const quote = (value: string) => "'" + value.replaceAll("'", "'\"'\"'") + "'";

function saveInstaller(args: string, credential: string, origin: string, ca: string, packages: Package[]) {
  const targets = packages.map(item => '  ' + item.os + ':' + item.architecture + ') url=' +
    quote(origin + item.path) + '; checksum=' + quote(item.sha256!) + ' ;;');
  const script = [
    '#!/bin/sh', 'set -eu', 'umask 077',
    '[ "$(id -u)" = 0 ] || { echo "请以管理员身份运行此脚本。" >&2; exit 1; }',
    'work=$(mktemp -d)',
    'trap \'rm -rf "$work"\' 0', "trap 'exit 1' HUP INT TERM",
    ...(ca ? ['cat > "$work/ca.pem" <<\'SWITCHYARD_PUBLIC_CA\'', ca.trim(), 'SWITCHYARD_PUBLIC_CA'] : []),
    'case "$(uname -s)" in',
    '  Linux) os=linux ;;',
    '  FreeBSD) os=freebsd ;;',
    '  *) echo "此系统没有可用的接入安装包。" >&2; exit 1 ;;',
    'esac',
    'arch=$(uname -m)',
    'case "$arch" in',
    '  x86_64) arch=amd64 ;;', '  aarch64) arch=arm64 ;;', '  armv[5-8]*) arch=arm ;;', '  i[3-6]86) arch=386 ;;',
    "  mips|mips64) endian=$(od -An -t u1 -j 5 -N 1 /bin/sh | awk '{print $1}')",
    '    if [ "$endian" = 1 ]; then arch="$arch"le; fi ;;',
    'esac',
    'case "$os:$arch" in', ...targets,
    '  *) echo "控制器没有提供 $os/$arch 安装包。" >&2; exit 1 ;;', 'esac',
    'if command -v curl >/dev/null 2>&1; then',
    '  curl --fail --silent --show-error --proto \'=https\' ' + (ca ? '--cacert "$work/ca.pem" ' : '') + '-o "$work/switchyard" "$url"',
    'elif [ "$os" = freebsd ]; then',
    '  ' + (ca ? 'SSL_CA_CERT_FILE="$work/ca.pem" ' : '') + 'fetch -q -o "$work/switchyard" "$url"',
    'else',
    ...(ca ? [
      '  if wget --help 2>&1 | grep -q -- "--ca-certificate"; then',
      '    download_status=0',
      '    wget -q --ca-certificate="$work/ca.pem" -O "$work/switchyard" "$url" || download_status=$?',
      '    if [ "$download_status" = 5 ] && command -v uclient-fetch >/dev/null 2>&1; then',
      '      # Some OpenWrt TLS backends cannot verify IP-address SANs. Verify the public binary against its pinned checksum below.',
      '      wget -q --no-check-certificate -O "$work/switchyard" "$url"',
      '    elif [ "$download_status" != 0 ]; then',
      '      exit "$download_status"',
      '    fi',
      '  else',
      '    # This public download carries no credential. The pinned checksum below is mandatory.',
      '    wget -q --no-check-certificate -O "$work/switchyard" "$url"',
      '  fi',
    ] : ['  wget -q -O "$work/switchyard" "$url"']),
    'fi',
    'if command -v sha256sum >/dev/null 2>&1; then',
    '  actual=$(sha256sum "$work/switchyard" | awk \'{ print $1 }\')',
    'else', '  actual=$(sha256 -q "$work/switchyard")', 'fi',
    '[ "$actual" = "$checksum" ] || { echo "接入安装包校验失败。" >&2; exit 1; }',
    'chmod 700 "$work/switchyard"',
    'printf \'%s\\n\' ' + quote(credential) + ' | "$work/switchyard" ' + args + (ca ? ' --ca-file "$work/ca.pem"' : ''),
    '',
  ].join('\n');
  const url = URL.createObjectURL(new Blob([script], { type: 'text/x-shellscript' }));
  const link = document.createElement('a');
  link.href = url;
  link.download = 'switchyard-join.sh';
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 30000);
}

export function NodeEnrollment({ tenantId, onClose, onAccessLost }: {
  tenantId: string;
  onClose: (refresh: boolean) => void;
  onAccessLost: (error: ControlError) => void;
}) {
  const [alias, setAlias] = useState('');
  const [platform, setPlatform] = useState<keyof typeof platforms>('openwrt');
  const [request, setRequest] = useState<Request>();
  const [record, setRecord] = useState<Enrollment>();
  const [credential, setCredential] = useState<string>();
  const [controllerURL, setControllerURL] = useState('');
  const [packages, setPackages] = useState<Package[]>([]);
  const [controllerCA, setControllerCA] = useState('');
  const [problem, setProblem] = useState<unknown>();
  const [busy, setBusy] = useState(false);
  const controller = useRef<AbortController>();
  useEffect(() => {
    controller.current = new AbortController();
    return () => controller.current?.abort();
  }, []);

  function validated(value: Enrollment | undefined, id?: string): Enrollment {
    if (!value?.enrollmentId || !value.nodeId || value.tenantId !== tenantId || value.platform !== platforms[platform] ||
        (id && id !== value.enrollmentId) || !['waiting', 'expired', 'cancelled', 'connected', 'ready', 'disabled', 'credential-expired'].includes(value.state ?? '')) {
      throw new Error('Invalid node enrollment response');
    }
    return value;
  }

  function failed(error: unknown) {
    if (error instanceof ControlError && [401, 403].includes(error.status)) {
      setCredential(undefined);
      onAccessLost(error);
    } else setProblem(error);
  }

  useEffect(() => {
    const id = record?.enrollmentId;
    if (!id || !['waiting', 'connected'].includes(record.state ?? '')) return;
    const abort = new AbortController();
    let timer: ReturnType<typeof setTimeout>;
    async function poll() {
      try {
        const { data, response } = await api.GET('/v1/node-enrollment', { params: { query: { tenantId, enrollmentId: id! } }, signal: abort.signal });
        if (!response.ok) throw new ControlError(response.status);
        const next = validated(data, id);
        if (abort.signal.aborted) return;
        setProblem(undefined);
        setRecord(next);
        if (next.state !== 'waiting') setCredential(undefined);
        if (next.state === 'waiting' || next.state === 'connected') timer = setTimeout(() => void poll(), 2500);
      } catch (error) {
        if (abort.signal.aborted) return;
        failed(error);
        if (!(error instanceof ControlError && [401, 403, 404].includes(error.status))) timer = setTimeout(() => void poll(), 5000);
      }
    }
    timer = setTimeout(() => void poll(), 2000);
    return () => { abort.abort(); clearTimeout(timer); };
  }, [tenantId, record?.enrollmentId, record?.state]);

  async function create() {
    if (!controller.current || busy) return;
    const signal = controller.current.signal;
    const fields = request ?? { tenantId, nodeAlias: alias.trim(), platform: platforms[platform], namespaceId: 'root', operationId: crypto.randomUUID() };
    setRequest(fields);
    setBusy(true);
    setProblem(undefined);
    try {
      const { data, response } = await api.POST('/v1/node-enrollments', { body: fields, signal });
      if (!response.ok) throw new ControlError(response.status);
      const entry = validated(data?.enrollment);
      if (data?.controllerUrl !== location.origin) throw new Error('Invalid controller address');
      if (signal.aborted) return;
      setRecord(entry);
      setControllerURL(data.controllerUrl);
      setPackages((data.packages ?? []).filter(item => item.os && item.architecture && item.sha256 &&
        /^[a-f0-9]{64}$/.test(item.sha256) && /^[a-z0-9]+$/.test(item.os) && /^[a-z0-9]+$/.test(item.architecture) &&
        item.path === '/node-install/' + item.sha256 + '/switchyard-' + item.os + '-' + item.architecture));
      setControllerCA(data.controllerCaPem ?? '');
      setCredential(data.credential || undefined);
    } catch (error) {
      if (!signal.aborted) failed(error);
    } finally {
      if (!signal.aborted) setBusy(false);
    }
  }

  async function cancel() {
    if (!controller.current || !record?.enrollmentId || busy) return;
    const signal = controller.current.signal;
    setBusy(true);
    setProblem(undefined);
    try {
      const { data, response } = await api.POST('/v1/node-enrollment:cancel', { body: { tenantId, enrollmentId: record.enrollmentId }, signal });
      if (!response.ok) throw new ControlError(response.status);
      if (signal.aborted) return;
      setRecord(validated(data, record.enrollmentId));
      setCredential(undefined);
    } catch (error) {
      if (!signal.aborted) failed(error);
    } finally {
      if (!signal.aborted) setBusy(false);
    }
  }

  const step = !record ? 0 : record.state === 'ready' ? 3 : record.state === 'connected' ? 2 : 1;
  const canReset = !!record && ['expired', 'cancelled', 'disabled'].includes(record.state ?? '');
  const args = record && controllerURL ? `node-enroll --controller ${quote(controllerURL)} --tenant ${quote(tenantId)} --enrollment ${quote(record.enrollmentId!)} --platform ${platform} --supervise` : '';
  return <SyDrawer rootClassName="sy-drawer" title="接入节点" width={720} open onClose={() => onClose(step >= 2)}
    footer={<div className="sy-binding-footer"><Space>
      <Button onClick={() => onClose(step >= 2)}>{step === 3 ? '返回节点列表' : '关闭'}</Button>
      {step === 0 && <Button type="primary" loading={busy} disabled={!alias.trim()} onClick={() => void create()}>{request ? '重新获取接入脚本' : '生成接入脚本'}</Button>}
      {record?.state === 'waiting' && <Popconfirm title="撤销后，这份接入脚本将无法使用。" onConfirm={() => void cancel()}>
        <Button loading={busy}>撤销接入凭据</Button>
      </Popconfirm>}
      {step === 3 && record?.nodeId && <Button href={`/egresses?${new URLSearchParams({ tenantId, nodeId: record.nodeId, create: '1' })}`}>设为稳定出口</Button>}
      {step === 3 && record?.nodeId && <Button type="primary" href={`/nodes?${new URLSearchParams({ tenantId, nodeId: record.nodeId })}`}>查看节点接口</Button>}
      {canReset && <Button type="primary" onClick={() => { setRecord(undefined); setRequest(undefined); setProblem(undefined); }}>重新接入</Button>}
    </Space></div>}>
    <div className="sy-binding-flow">
      <Steps size="small" current={step} items={['节点信息', '下载并运行脚本', '节点核对', '完成'].map(title => ({ title }))} />
      {problem !== undefined && <InlineStateBanner status="unknown" title={controlMessage(problem)} />}
      <SyStepSlide step={String(step)} index={step}>{step === 0 && <Form layout="vertical" requiredMark={false}>
        <Form.Item label="节点名称"><Input value={alias} placeholder="例如：宿舍路由器" disabled={!!request} maxLength={100} onChange={event => setAlias(event.target.value)} /></Form.Item>
        <Form.Item label="系统"><SySegmented value={platform} disabled={!!request} options={[
          { label: 'OpenWrt', value: 'openwrt' }, { label: 'OPNsense', value: 'opnsense' }, { label: 'Linux', value: 'linux' },
        ]} onChange={setPlatform} /></Form.Item>
      </Form>}
      {record?.state === 'waiting' && <>
        {credential && packages.length ? <>
          <div className="sy-binding-impact"><InfoCircleOutlined aria-hidden /><span>下载接入脚本并上传到节点（例如 <code>scp switchyard-join.sh root@&lt;节点 IP&gt;:/tmp/</code>），然后在节点终端以管理员身份运行 <code>sh /tmp/switchyard-join.sh</code>。</span></div>
          <Space><Button type="primary" onClick={() => saveInstaller(args, credential, controllerURL, controllerCA, packages)}>下载接入脚本</Button>
            {record.expiresAt && <span>有效至 {new Date(record.expiresAt).toLocaleTimeString()}</span>}
          </Space>
        </> : <InlineStateBanner status="unsupported" title={credential ? '控制器未提供此系统的安装包' : '本次接入脚本无法再次下载'}>
          {credential ? '请联系平台管理员提供节点安装包。' : '请撤销本次接入后重新生成。'}
        </InlineStateBanner>}
        <InlineStateBanner status="pending" title="等待节点连接" />
      </>}
      {record?.state === 'connected' && <InlineStateBanner status="in_progress" title="节点已连接，正在读取接口" />}
      {record?.state === 'ready' && <InlineStateBanner status="confirmed" title={`${record.nodeAlias || alias} 已接入`}>
        请先查看并确认节点接口，确认后可将其<a href={`/egresses?${new URLSearchParams({ tenantId, nodeId: record.nodeId!, create: '1' })}`}>设为稳定出口</a>，也可以<a href={`/subjects?${new URLSearchParams({ tenantId, nodeId: record.nodeId! })}`}>查看接入设备</a>。
      </InlineStateBanner>}
      {record?.state === 'credential-expired' && <InlineStateBanner status="stale" title="节点证书已过期" />}
      {canReset && <InlineStateBanner status="stale" title={record?.state === 'expired' ? '接入凭据已过期' : '本次接入已结束'} />}
      {record && <Collapse className="sy-technical" items={[{ key: 'details', label: '技术详情', children: <dl className="sy-detail-list">
        <div><dt>节点标识</dt><dd>{record.nodeId}</dd></div>
        <div><dt>接入编号</dt><dd>{record.enrollmentId}</dd></div>
      </dl> }]} />}</SyStepSlide>
    </div>
  </SyDrawer>;
}
