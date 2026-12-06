export type BatchDeviceAction = 'mesh-withdraw' | 'update' | 'keep';

export function batchDeviceAction(row: {
  meshManaged?: boolean;
  binding?: { managed?: boolean; policy?: { resourceId?: string; revision?: string } };
}, mode: 'bind' | 'unbind', target?: { resourceId: string; revision?: string }): BatchDeviceAction {
  if (mode === 'unbind' && row.meshManaged) return 'mesh-withdraw';
  if (mode === 'unbind') return row.binding?.managed ? 'update' : 'keep';
  const policy = row.binding?.policy;
  return !row.binding?.managed || policy?.resourceId !== target?.resourceId || policy?.revision !== target?.revision ? 'update' : 'keep';
}
