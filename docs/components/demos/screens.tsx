import { useState } from 'react';
import { Button, SegmentedControl } from '@flanksource/clicky-ui/components';
import {
  Badge,
  DataTable,
  type BadgeStatus,
  type DataTableColumn,
  type DataTableProps,
} from '@flanksource/clicky-ui/data';
import {
  findingGroups,
  resources,
  runs,
  targets,
  type DemoFindingGroup,
  type DemoResource,
  type DemoTarget,
  type ResourceStatus,
  type Severity,
  type SeverityCounts,
  type TargetClass,
} from './fixtures';
import { Marker, Screen, Toolbar } from './Screen';
import { useDemoTheme } from './ShadowFrame';

// DataTable only follows its theme prop when controlled (onThemeChange set);
// otherwise it keeps the theme it mounted with. The docs page owns the theme,
// and the table's own theme control is hidden, so there is nothing to handle.
const ignoreThemeChange = () => {};

function Table<T extends Record<string, unknown>>(props: DataTableProps<T>) {
  return <DataTable<T> {...props} theme={useDemoTheme()} onThemeChange={ignoreThemeChange} />;
}

const SEVERITY_STATUS: Record<Severity, BadgeStatus> = {
  critical: 'error',
  high: 'error',
  medium: 'warning',
  low: 'info',
  info: 'info',
};

function SeverityBadge({ severity }: { severity: Severity }) {
  return <Badge variant="status" status={SEVERITY_STATUS[severity]} value={severity} />;
}

function ClassPill({ value }: { value: TargetClass }) {
  return <span className={`demo-pill demo-pill--${value}`}>{value}</span>;
}

function SeverityCountsRow({ counts }: { counts: SeverityCounts }) {
  const entries = Object.entries(counts) as [Severity, number][];
  return (
    <span className="demo-row">
      {entries.map(([severity, count]) => (
        <Badge key={severity} variant="status" status={SEVERITY_STATUS[severity]} label={severity} value={count} />
      ))}
    </span>
  );
}

const targetColumns: DataTableColumn<DemoTarget>[] = [
  { key: 'id', label: 'Target', grow: true, render: (value) => <span className="demo-mono">{String(value)}</span> },
  {
    key: 'kind',
    label: 'Kind',
    render: (value) => <span className="demo-pill demo-pill--kind">{value === 'host' ? 'Host' : 'Provider context'}</span>,
  },
  { key: 'class', label: 'Class', render: (value) => <ClassPill value={value as TargetClass} /> },
  { key: 'tags', label: 'Tags', render: (value) => (value as string[]).join(', ') || '—' },
  { key: 'profiles', label: 'Profiles', render: (value) => (value as string[]).join(', ') || '—' },
  {
    key: 'last_status',
    label: 'HTTP',
    render: (value) =>
      value ? <Badge variant="status" status={Number(value) >= 300 ? 'info' : 'success'} value={String(value)} /> : '—',
  },
  { key: 'findings', label: 'Findings', render: (value) => (value ? String(value) : '—') },
];

const CLASS_FILTERS = ['all', 'unclassified', 'prod', 'non-prod', 'public'] as const;
type ClassFilter = (typeof CLASS_FILTERS)[number];

export function InventoryScreen() {
  const [filter, setFilter] = useState<ClassFilter>('all');
  const rows = filter === 'all' ? targets : targets.filter((target) => target.class === filter);
  return (
    <Screen
      route="/inventory"
      tab="Inventory"
      callouts={[
        { title: 'Add target', body: 'Opens a form driven by the target schema. A host needs a hostname and a class; a provider context needs an id, provider and credential mode.' },
        { title: 'Discover targets', body: 'Resolves DNS, scans ports and probes HTTP. New hosts arrive as unclassified with the safe profile.' },
        { title: 'Scan', body: 'Runs an engine and profile over the targets you select, after discovery has refreshed them.' },
        { title: 'Filter by class', body: 'Try Unclassified: that is the review queue discovery fills. Click a row to open its detail page.' },
      ]}
    >
      <Toolbar>
        <span className="demo-row">
          <Button size="sm">Add target</Button>
          <Marker n={1} />
        </span>
        <span className="demo-row">
          <Button size="sm" variant="outline">
            Discover targets
          </Button>
          <Marker n={2} />
        </span>
        <span className="demo-row">
          <Button size="sm" variant="outline">
            Scan
          </Button>
          <Marker n={3} />
        </span>
        <span className="demo-spacer" />
        <span className="demo-row">
          <SegmentedControl<ClassFilter>
            size="sm"
            value={filter}
            onChange={setFilter}
            aria-label="Filter by class"
            options={CLASS_FILTERS.map((id) => ({ id, label: id === 'all' ? 'All' : id }))}
          />
          <Marker n={4} />
        </span>
      </Toolbar>
      <Table<DemoTarget> data={rows} columns={targetColumns} getRowId={(row) => row.id} />
    </Screen>
  );
}

const findingColumns: DataTableColumn<DemoFindingGroup>[] = [
  { key: 'severity', label: 'Severity', render: (value) => <SeverityBadge severity={value as Severity} /> },
  { key: 'checkId', label: 'Check', render: (value) => <span className="demo-mono">{String(value)}</span> },
  { key: 'title', label: 'Title', grow: true },
  { key: 'hosts', label: 'Affected', render: (value) => (value as string[]).join(', ') },
];

export function ScansScreen() {
  const [selected, setSelected] = useState(runs[0]!.id);
  const run = runs.find((candidate) => candidate.id === selected)!;
  return (
    <Screen
      route={`/scans/${run.id}`}
      tab="Scans"
      callouts={[
        { title: 'Every run', body: 'Each run lists its engine, profile, selection and severity breakdown, plus how many findings mute rules removed.' },
        { title: 'Findings by check', body: 'Findings are grouped by check, with the affected hosts on each row. Open one for remediation, references and a reproduce curl.' },
        { title: 'Artifacts', body: 'Every file the run kept: the resolved targets, the raw engine output, the effective config, mutes.json and the log.' },
      ]}
    >
      <div className="demo-split">
        <div className="demo-panel">
          <div className="demo-panel__title">
            Runs <Marker n={1} />
          </div>
          <ul className="demo-list">
            {runs.map((candidate) => (
              <li key={candidate.id}>
                <button
                  type="button"
                  className={candidate.id === selected ? 'demo-list__item demo-list__item--active' : 'demo-list__item'}
                  onClick={() => setSelected(candidate.id)}
                >
                  <span className="demo-row">
                    <strong>{candidate.engine}</strong>
                    <span className="demo-muted">{candidate.profile}</span>
                    <span className="demo-spacer" />
                    <span className="demo-muted">{candidate.started}</span>
                  </span>
                  <span className="demo-mono demo-muted">{candidate.selection}</span>
                  <SeverityCountsRow counts={candidate.counts} />
                  {candidate.muted ? <span className="demo-muted">{candidate.muted} muted</span> : null}
                </button>
              </li>
            ))}
          </ul>
        </div>
        <div className="demo-panel">
          <div className="demo-panel__title">
            Findings <Marker n={2} />
            <span className="demo-spacer" />
            <Button size="xs" variant="outline">
              Artifacts
            </Button>
            <Marker n={3} />
          </div>
          <Table<DemoFindingGroup>
            data={findingGroups[run.id] ?? []}
            columns={findingColumns}
            getRowId={(row) => row.checkId}
          />
        </div>
      </div>
    </Screen>
  );
}

const RESOURCE_STATUS: Record<ResourceStatus, BadgeStatus> = {
  open: 'error',
  resolved: 'success',
  muted: 'info',
  manual: 'warning',
};

const resourceColumns: DataTableColumn<DemoResource>[] = [
  {
    key: 'status',
    label: 'State',
    render: (value) => <Badge variant="status" status={RESOURCE_STATUS[value as ResourceStatus]} value={String(value)} />,
  },
  { key: 'name', label: 'Resource', grow: true, render: (value) => <span className="demo-mono">{String(value)}</span> },
  { key: 'type', label: 'Type' },
  { key: 'scope', label: 'Account' },
  { key: 'check', label: 'Check', render: (value) => <span className="demo-mono">{String(value)}</span> },
  { key: 'lastSeen', label: 'Last seen' },
];

export function ResourcesScreen() {
  return (
    <Screen
      route="/resources"
      tab="Resources"
      callouts={[
        { title: 'Resolved means fixed', body: 'logs-archive failed in an earlier run and passed in this one. Only engines that report passes (Prowler, InSpec) resolve findings.' },
        { title: 'Muted is visible', body: 'An accepted problem shows the rule that accepts it, instead of looking clean.' },
        { title: 'Sync insights', body: 'Previews which Mission Control config item each state would attach to before anything is pushed.' },
      ]}
    >
      <Toolbar>
        <Marker n={1} />
        <span className="demo-muted">Resolved</span>
        <Marker n={2} />
        <span className="demo-muted">Muted</span>
        <span className="demo-spacer" />
        <Button size="sm" variant="outline">
          Sync insights
        </Button>
        <Marker n={3} />
      </Toolbar>
      <Table<DemoResource> data={resources} columns={resourceColumns} getRowId={(row) => row.id} />
    </Screen>
  );
}

export function MuteScreen() {
  const [previewed, setPreviewed] = useState(false);
  return (
    <Screen
      route="/mutes/new"
      tab="Mutes"
      callouts={[
        { title: 'Select narrowly', body: 'Rows are ANDed, values within a row ORed. A rule that names only an engine, or nothing at all, is refused.' },
        { title: 'Narrow further with CEL', body: 'An optional expression over the OCSF finding. Unknown paths are rejected when you save.' },
        { title: 'What would this hide?', body: 'A muted finding is dropped, not marked, so preview the rule against finished runs before saving it.' },
      ]}
    >
      <div className="demo-panel">
        <div className="demo-panel__title">
          New mute rule <Marker n={1} />
        </div>
        <div className="demo-field">
          <span className="demo-field__label">Name</span>
          <span className="demo-field__value">accepted-open-redirect</span>
        </div>
        <div className="demo-field">
          <span className="demo-field__label">Templates</span>
          <span className="demo-field__value">open-redirect</span>
        </div>
        <div className="demo-field">
          <span className="demo-field__label">Engines</span>
          <span className="demo-field__value">nuclei</span>
        </div>
        <div className="demo-field">
          <span className="demo-field__label">Targets</span>
          <span className="demo-field__value">app.example.com</span>
        </div>
        <div className="demo-field">
          <span className="demo-field__label">
            Expression <Marker n={2} />
          </span>
          <span className="demo-field__value">finding.matchedAt.contains("next=")</span>
        </div>
        <div className="demo-field">
          <span className="demo-field__label">Comment</span>
          <span className="demo-field__value">Redirect target is allow-listed server-side</span>
        </div>
        <Toolbar>
          <Button size="sm" variant="outline" onClick={() => setPreviewed(true)}>
            What would this hide?
          </Button>
          <Marker n={3} />
          <span className="demo-spacer" />
          <Button size="sm">Save rule</Button>
        </Toolbar>
        {previewed ? (
          <div className="demo-result">
            Would have removed <strong>1 finding</strong> from <strong>1 finished run</strong>:{' '}
            <span className="demo-mono">open-redirect</span> on <span className="demo-mono">app.example.com</span>.
          </div>
        ) : null}
      </div>
    </Screen>
  );
}
