import { SyDrawer, SyStepPanels } from './motion-primitives';
import { useEffect, useState } from 'react';
import { InfoCircleOutlined } from '@ant-design/icons';
import { Button, Form, Select, Spin, Steps } from 'antd';
import { addressGroupChanges, addressGroupLibrary, linkGroups, transferGroups, withContained, type AddressGroupLibrary } from '../api/address-group';
import type { ConsoleResource } from '../api/console-directory';
import { controlMessage, type AddressGroup, type Intent } from '../api/control';
import { getLibrary, type LibraryCurrent, type LibraryScope } from '../api/object-library';
import { AddressGroupChanges } from './address-group-changes';
import { InlineStateBanner } from './clear-track';
import { LIBRARY_MEMBER_LIMIT, LibraryChangeDetails, LibraryChangeFooter, LibraryChangeNotice, useLibraryChange } from './library-change';

type Props = { intent: Intent; groups: AddressGroup[]; resources: ConsoleResource[]; onClose: () => void; onAccessLost: (error: unknown) => void;
  onDone: (intent: Intent, library: AddressGroupLibrary) => void };

/** Moves groups which exist only in one package into an object library and links the package to them. */
export function PolicyGroupTransfer({ tenantId, libraries, ...props }: Props & { tenantId: string; libraries: ConsoleResource[] }) {
  const [resourceId, setResourceId] = useState(libraries[0]?.resourceId);
  const [current, setCurrent] = useState<{ resourceId: string; library?: LibraryCurrent }>();
  const [problem, setProblem] = useState<unknown>();
  const resource = libraries.find(row => row.resourceId === resourceId);
  useEffect(() => {
    if (!resource) return;
    const abort = new AbortController();
    setCurrent(undefined); setProblem(undefined);
    getLibrary({ tenantId, libraryId: resource.libraryId!, resourceId: resource.resourceId }, abort.signal)
      .then(library => { if (!abort.signal.aborted) setCurrent({ resourceId: resource.resourceId, library }); })
      .catch(error => { if (!abort.signal.aborted) setProblem(error); });
    return () => abort.abort();
  }, [tenantId, resourceId]);
  if (resource && current?.resourceId === resourceId) return <Transfer key={resourceId} {...props} current={current.library} resource={resource}
    scope={{ tenantId, libraryId: resource.libraryId!, resourceId: resource.resourceId }} libraries={libraries} onLibrary={setResourceId} />;
  return <SyDrawer rootClassName="sy-drawer" width={620} open title="移入对象库" onClose={props.onClose}
    footer={<div className="sy-binding-footer"><Button onClick={props.onClose}>取消</Button></div>}>
    {problem !== undefined ? <InlineStateBanner status="unknown" title={controlMessage(problem)} /> : <Spin />}
  </SyDrawer>;
}

function Transfer({ intent, groups, resources, current, resource, scope, libraries, onLibrary, onClose, onAccessLost, onDone }: Props & {
  current?: LibraryCurrent; resource: ConsoleResource; scope: LibraryScope; libraries: ConsoleResource[]; onLibrary: (id: string) => void;
}) {
  const [selected, setSelected] = useState(groups.filter(group => group.members.length <= LIBRARY_MEMBER_LIMIT).map(group => group.id));
  const [problem, setProblem] = useState<unknown>();
  const [linking, setLinking] = useState(false);
  const [saved, setSaved] = useState(false);
  const name = resource.alias || '对象库';
  const change = useLibraryChange({ scope, initial: current, onAccessLost, onSaved: () => { setSaved(true); void link(); } });
  const moving = withContained(groups, selected);
  const count = [...(change.baseline?.library.addressGroups ?? []), ...moving].reduce((sum, group) => sum + group.members.length, 0);
  const tooMany = count > LIBRARY_MEMBER_LIMIT;
  const picks = moving.map(group => ({ libraryId: scope.libraryId, groupId: group.id }));
  const linked = (library: LibraryCurrent) => linkGroups(intent, [addressGroupLibrary(library, name)], picks);
  async function link() {
    setLinking(true); setProblem(undefined);
    try {
      const library = await getLibrary(scope, new AbortController().signal);
      if (!library) throw new Error('Missing saved library');
      onDone(linked(library), addressGroupLibrary(library, name));
    } catch (error) { setProblem(error); }
    finally { setLinking(false); }
  }
  const reviewed = change.reviewed;
  // Preview how the package reads once linked; a name already in the library uses the library content.
  const difference = reviewed ? addressGroupChanges(intent, linkGroups(intent, [{ libraryId: scope.libraryId, name, revision: '1', sha256: '', sources: new Set(),
    groups: reviewed.preview.after.addressGroups ?? [] }], picks)) : [];
  const added = reviewed ? moving.filter(group => !(reviewed.before.addressGroups ?? []).some(item => item.id === group.id)) : [];
  const locked = change.locked || linking;
  return <SyDrawer rootClassName="sy-drawer" width={620} open title="移入对象库" onClose={locked ? undefined : onClose} closable={!locked} keyboard={!locked} maskClosable={!locked}
    footer={saved ? <div className="sy-binding-footer"><Button disabled={linking} onClick={onClose}>关闭</Button><Button type="primary" loading={linking} onClick={() => void link()}>重新读取对象库</Button></div> :
      <LibraryChangeFooter change={change} submitLabel="移入对象库" disabled={!selected.length || tooMany} onClose={onClose}
        onPreview={() => void change.preview(library => transferGroups(library, moving))} />}>
    <div className="sy-binding-flow">
      <Steps size="small" current={reviewed ? 1 : 0} items={[{ title: '配置' }, { title: '确认变更' }]} />
      <LibraryChangeNotice change={change} resources={resources} />
      {problem !== undefined && <InlineStateBanner status="unknown" title="已移入对象库，但暂时无法读取最新版本">{controlMessage(problem)}</InlineStateBanner>}
      <SyStepPanels reviewing={!!reviewed} configuration={<Form layout="vertical" component="div" disabled={locked}>
        <Form.Item label="对象库"><Select aria-label="对象库" value={resource.resourceId} onChange={onLibrary} options={libraries.map(row => ({ value: row.resourceId, label: row.alias || row.libraryId }))} /></Form.Item>
        <Form.Item label="地址组" validateStatus={tooMany ? 'error' : undefined} help={tooMany ? `单个对象库最多保存 ${LIBRARY_MEMBER_LIMIT} 个地址，当前共 ${count} 个` : undefined}><Select aria-label="地址组" mode="multiple" value={selected} onChange={setSelected} options={groups.map(group => ({ value: group.id, label: group.id }))} /></Form.Item>
      </Form>} confirmation={reviewed && <div className="sy-binding-confirm-main">
        <dl className="sy-detail-list">
          <div><dt>对象库</dt><dd>{name}</dd></div>
          {added.length > 0 && <div><dt>新增地址组</dt><dd>{added.map(group => group.id).join('、')}</dd></div>}
          {added.length < moving.length && <div><dt>使用已有</dt><dd>{moving.filter(group => !added.includes(group)).map(group => group.id).join('、')}</dd></div>}
        </dl>
        {difference.length > 0 && <AddressGroupChanges changes={difference} />}
        <div className="sy-binding-impact"><InfoCircleOutlined aria-hidden="true" /><span>移入后，策略包草稿改用对象库中的版本，预览并下发后生效。</span></div>
        <LibraryChangeDetails change={change} />
      </div>} />
    </div>
  </SyDrawer>;
}
