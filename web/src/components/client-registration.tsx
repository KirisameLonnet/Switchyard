import { SyDrawer } from './motion-primitives';
import { useEffect, useRef, useState } from 'react';
import { InfoCircleOutlined } from '@ant-design/icons';
import { Button, Collapse, Form, Input, Space, Steps } from 'antd';
import { SyPopconfirm as Popconfirm } from './popup-motion';
import { ControlError } from '../api/control';
import { clientRegistrationRequest, readInventoryRows, registerDiscoveredClient, registeredRoleURL } from '../api/inventory';
import type { DiscoveredClient, IngressSubject, RegisterClientRequest } from '../api/inventory';
import { ACK_UNKNOWN_MESSAGE } from './ack-unknown';
import { HashChip, InlineStateBanner, StatusBadge } from './clear-track';
import { sameDiscoveredClientEvidence } from './client-registration-state';

type Entry = {
  client: DiscoveredClient;
  alias: string;
  request?: RegisterClientRequest;
  result?: 'added' | 'changed' | 'retry';
  subject?: IngressSubject;
};

type Props = {
  clients: DiscoveredClient[];
  onClose: (refresh: boolean) => void;
  onAccessLost: (error: ControlError) => void;
  onConfigurePolicy?: (subject: IngressSubject, address?: string) => void;
};

export function ClientRegistration({ clients, onClose, onAccessLost, onConfigurePolicy }: Props) {
  const [entries, setEntries] = useState<Entry[]>(() => clients.map(client => ({
    client,
    alias: client.candidate?.nativeName || client.candidate?.addresses?.[0]?.split('/')[0] || '',
  })));
  const [step, setStep] = useState<'configure' | 'confirm' | 'result'>('configure');
  const [busy, setBusy] = useState(false);
  const running = useRef<AbortController>();
  useEffect(() => () => running.current?.abort(), []);

  const added = entries.filter(entry => entry.result === 'added').length;
  const failed = entries.some(entry => entry.result === 'changed');
  const retry = entries.some(entry => entry.result === 'retry');
  const valid = entries.every(entry => {
    const name = entry.alias.trim();
    return name.length > 0 && new TextEncoder().encode(name).length <= 256 && !/[\p{Cc}]/u.test(name);
  });
  function review() {
    setEntries(entries.map(entry => ({ ...entry, request: clientRegistrationRequest(entry.client, entry.alias) })));
    setStep('confirm');
  }

  async function save() {
    if (running.current) return;
    const controller = new AbortController();
    running.current = controller;
    setBusy(true);
    setStep('result');
    try {
      const results = [...entries];
      let refreshedClients: DiscoveredClient[] | undefined;
      const refreshRemaining = async (fromIndex: number): Promise<boolean> => {
        const currentEntry = results[fromIndex];
        const tenantId = currentEntry?.client.observation?.tenantId;
        const nodeId = currentEntry?.client.observation?.nodeId;
        if (!tenantId || !nodeId) return false;
        const rows = await readInventoryRows({ kind: 'clients', tenantId, nodeId }, controller.signal);
        if (controller.signal.aborted) return false;
        refreshedClients = rows.flatMap(row => row.discoveredClient ? [row.discoveredClient] : []);
        let updatedCurrent = false;
        for (let i = fromIndex; i < results.length; i++) {
          const item = results[i];
          if (item.result === 'added' || item.result === 'changed') continue;
          const fresh = refreshedClients.find(candidate => sameDiscoveredClientEvidence(item.client, candidate));
          if (!fresh) continue;
          results[i] = { ...item, client: fresh, request: clientRegistrationRequest(fresh, item.alias) };
          if (i === fromIndex) updatedCurrent = true;
        }
        if (updatedCurrent) setEntries([...results]);
        return updatedCurrent;
      };
      for (let index = 0; index < results.length; index++) {
        let entry = results[index];
        if (entry.result === 'added' || entry.result === 'changed' || !entry.request) continue;
        let result: Entry['result'];
        let subject: IngressSubject | undefined;
        let retriedOnRefresh = false;
        while (true) {
          try {
            subject = await registerDiscoveredClient(entry.request!, controller.signal);
            result = 'added';
            break;
          } catch (error) {
            if (controller.signal.aborted) return;
            if (error instanceof ControlError && [401, 403, 404].includes(error.status)) {
              onAccessLost(error);
              return;
            }
            if (!retriedOnRefresh && error instanceof ControlError && error.status === 409) {
              retriedOnRefresh = true;
              try {
                if (await refreshRemaining(index)) {
                  entry = results[index];
                  continue;
                }
              } catch (refreshError) {
                if (controller.signal.aborted) return;
                if (refreshError instanceof ControlError && [401, 403, 404].includes(refreshError.status)) {
                  onAccessLost(refreshError);
                  return;
                }
              }
            }
            result = error instanceof ControlError && [400, 409, 412].includes(error.status) ? 'changed' : 'retry';
            break;
          }
        }
        if (controller.signal.aborted) return;
        results[index] = { ...entry, result, subject };
        setEntries([...results]);
      }
    } finally {
      running.current = undefined;
      if (!controller.signal.aborted) setBusy(false);
    }
  }

  const close = () => onClose(step === 'result');
  const footer = <div className="sy-binding-footer">
    <Space>
      {step === 'configure' && <><Button onClick={close}>取消</Button><Button type="primary" disabled={!valid} onClick={review}>下一步</Button></>}
      {step === 'confirm' && <><Button onClick={() => setStep('configure')}>返回修改</Button><Button type="primary" onClick={() => void save()}>确认登记</Button></>}
      {step === 'result' && !busy && (retry ? <>
        <Popconfirm title="关闭后无法继续重试本次提交（不会撤回可能已生效的变更）" onConfirm={close} okText="关闭" cancelText="继续查看">
          <Button>放弃并关闭</Button>
        </Popconfirm>
        <Button type="primary" onClick={() => void save()}>重试本次提交</Button>
      </> : failed ? <Button onClick={close}>关闭并刷新</Button> : entries.length === 1 && entries[0].subject ? <>
        <Button onClick={close}>完成</Button>
        {onConfigurePolicy
          ? <Button type="primary" onClick={() => onConfigurePolicy(entries[0].subject!, entries[0].client.candidate?.addresses?.[0])}>立即设置上网策略</Button>
          : <Button type="primary" href={registeredRoleURL(entries[0].subject, entries[0].client.candidate?.addresses?.[0], true)}>立即设置上网策略</Button>}
      </> : <Button type="primary" onClick={close}>完成</Button>)}
    </Space>
  </div>;

  return <SyDrawer rootClassName="sy-drawer" open width={720} title="登记设备" footer={footer}
    onClose={busy || retry ? undefined : close} closable={!busy && !retry} maskClosable={!busy && !retry} keyboard={!busy && !retry}>
    <div className="sy-binding-flow">
      {step !== 'result' && <Steps size="small" current={step === 'configure' ? 0 : 1} items={[{ title: '配置' }, { title: '确认登记' }]} />}
      {step === 'configure' ? <>
        <div className="sy-binding-impact"><InfoCircleOutlined aria-hidden="true" /><span>登记只用于标识设备，不会改变当前网络连接。登记完成后可直接进入策略配置。</span></div>
        <Form layout="vertical" requiredMark={false}>
          {entries.map((entry, index) => <Form.Item key={entry.client.candidate?.candidateId}
            label={entries.length === 1 ? '设备名称' : `设备名称 · ${entry.client.candidate?.addresses?.[0]}`}
            extra={`${entry.client.interface?.nativeName} · ${entry.client.candidate?.addresses?.join('、')}`}>
            <Input value={entry.alias} placeholder="填写便于辨认的名称" maxLength={128} onChange={event => {
              const alias = event.target.value;
              setEntries(current => current.map((item, i) => i === index ? { ...item, alias } : item));
            }} />
          </Form.Item>)}
        </Form>
      </> : <>
        {retry && <InlineStateBanner status="ack_unknown" title="未收到服务器确认">{ACK_UNKNOWN_MESSAGE}</InlineStateBanner>}
        {!busy && failed && <InlineStateBanner status={added > 0 ? 'partial_failed' : 'conflict'}
          title={added > 0 ? `有 ${entries.length - added} 台设备未登记成功` : '设备未登记成功'}>
          节点采集记录已变化或设备状态已变更，未成功的设备未写入控制面，也不会产生审计日志。请关闭刷新列表核对后再试。
        </InlineStateBanner>}
        <dl className="sy-detail-list">
          {entries.map(entry => <div key={entry.client.candidate?.candidateId}>
            <dt>{entry.alias.trim()}</dt>
            <dd>{entry.client.interface?.nativeName} · {entry.client.candidate?.addresses?.[0]}
              {step === 'result' && <> <StatusBadge
                status={entry.result === 'added' ? 'confirmed' : entry.result === 'changed' ? 'conflict' : entry.result === 'retry' ? 'ack_unknown' : 'pending'}
                label={entry.result === 'added' ? '已登记' : entry.result === 'changed' ? '未登记（设备记录已变化）' : entry.result === 'retry' ? '结果待确认' : '等待登记'} /></>}
              {entries.length > 1 && entry.subject && (onConfigurePolicy
                ? <Button type="link" onClick={() => onConfigurePolicy(entry.subject!, entry.client.candidate?.addresses?.[0])}>设置上网策略</Button>
                : <Button type="link" href={registeredRoleURL(entry.subject, entry.client.candidate?.addresses?.[0], true)}>设置上网策略</Button>)}
            </dd>
          </div>)}
        </dl>
        {step === 'confirm' && <InlineStateBanner status="config_only" title="登记后可为这些设备设置策略，当前连接继续使用原有配置。" />}
        {step === 'result' && !busy && <div role="status">已登记 {added} / {entries.length} 台设备</div>}
        {retry && <Collapse className="sy-technical" items={[{ key: 'requests', label: '技术详情', children: entries.filter(entry => entry.result === 'retry').map(entry =>
          <HashChip key={entry.request?.operationId} label="排障请求号" value={entry.request?.operationId ?? ''} />) }]} />}
      </>}
    </div>
  </SyDrawer>;
}
