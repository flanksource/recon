// Illustrative data for the redrawn screens. Field names follow the API shapes
// the admin app renders (TargetDocument, Scan, Finding, Resource, MuteRule) so a
// reader who moves from the docs to the real UI sees the same columns.

export type TargetClass = 'public' | 'prod' | 'non-prod' | 'internal' | 'unclassified' | 'deactivated';
export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';

export type DemoTarget = {
  id: string;
  kind: 'host' | 'provider-context';
  class: TargetClass;
  tags: string[];
  profiles: string[];
  last_status?: number;
  open_ports?: number[];
  findings?: number;
  [key: string]: unknown;
};

export const targets: DemoTarget[] = [
  { id: 'app.example.com', kind: 'host', class: 'non-prod', tags: ['app'], profiles: ['safe'], last_status: 200, open_ports: [80, 443], findings: 4 },
  { id: 'api.example.com', kind: 'host', class: 'prod', tags: ['api', 'prod'], profiles: ['safe'], last_status: 200, open_ports: [443], findings: 2 },
  { id: 'www.example.com', kind: 'host', class: 'public', tags: ['site'], profiles: ['safe'], last_status: 301, open_ports: [80, 443], findings: 1 },
  { id: 'beta.example.com', kind: 'host', class: 'unclassified', tags: [], profiles: ['safe'], last_status: 200, open_ports: [443] },
  { id: 'old.example.com', kind: 'host', class: 'deactivated', tags: ['retired'], profiles: [] },
  { id: 'gcp-prod', kind: 'provider-context', class: 'prod', tags: ['gcp', 'prod'], profiles: ['gcp-cis-5-0-gcp'] },
];

export type SeverityCounts = Partial<Record<Severity, number>>;

export type DemoRun = {
  id: string;
  engine: string;
  profile: string;
  selection: string;
  phase: 'done' | 'failed' | 'running';
  started: string;
  counts: SeverityCounts;
  muted: number;
};

export const runs: DemoRun[] = [
  { id: 'run-3', engine: 'nuclei', profile: 'safe', selection: '--host app.example.com', phase: 'done', started: '2m ago', counts: { high: 1, medium: 2, low: 1 }, muted: 0 },
  { id: 'run-2', engine: 'prowler', profile: 'gcp-cis-5-0-gcp', selection: '--id gcp-prod', phase: 'done', started: '1h ago', counts: { high: 2, medium: 5, low: 3 }, muted: 1 },
  { id: 'run-1', engine: 'nuclei', profile: 'safe', selection: '--class public', phase: 'done', started: '1d ago', counts: { medium: 1 }, muted: 0 },
];

export type DemoFindingGroup = {
  checkId: string;
  title: string;
  severity: Severity;
  hosts: string[];
  [key: string]: unknown;
};

export const findingGroups: Record<string, DemoFindingGroup[]> = {
  'run-3': [
    { checkId: 'open-redirect', title: 'Open redirect via next parameter', severity: 'high', hosts: ['app.example.com'] },
    { checkId: 'missing-hsts', title: 'Strict-Transport-Security header missing', severity: 'medium', hosts: ['app.example.com'] },
    { checkId: 'cookie-without-secure', title: 'Session cookie without Secure flag', severity: 'medium', hosts: ['app.example.com'] },
    { checkId: 'server-banner', title: 'Server version disclosed', severity: 'low', hosts: ['app.example.com'] },
  ],
  'run-2': [
    { checkId: 'compute_firewall_ssh_open', title: 'Firewall allows SSH from 0.0.0.0/0', severity: 'high', hosts: ['gcp-prod'] },
    { checkId: 'cloudstorage_bucket_public', title: 'Bucket is publicly readable', severity: 'high', hosts: ['gcp-prod'] },
    { checkId: 'iam_sa_user_managed_keys', title: 'Service account has user-managed keys', severity: 'medium', hosts: ['gcp-prod'] },
  ],
  'run-1': [
    { checkId: 'weak-cipher-suites', title: 'TLS 1.0 cipher suites offered', severity: 'medium', hosts: ['www.example.com'] },
  ],
};

export type ResourceStatus = 'open' | 'resolved' | 'muted' | 'manual';

export type DemoResource = {
  id: string;
  name: string;
  type: string;
  scope: string;
  engine: string;
  status: ResourceStatus;
  check: string;
  lastSeen: string;
  [key: string]: unknown;
};

export const resources: DemoResource[] = [
  { id: 'r1', name: 'default-allow-ssh', type: 'compute/Firewall', scope: 'gcp-prod', engine: 'prowler', status: 'open', check: 'compute_firewall_ssh_open', lastSeen: '1h ago' },
  { id: 'r2', name: 'public-assets', type: 'storage/Bucket', scope: 'gcp-prod', engine: 'prowler', status: 'muted', check: 'cloudstorage_bucket_public', lastSeen: '1h ago' },
  { id: 'r3', name: 'logs-archive', type: 'storage/Bucket', scope: 'gcp-prod', engine: 'prowler', status: 'resolved', check: 'cloudstorage_bucket_public', lastSeen: '1h ago' },
  { id: 'r4', name: 'https://app.example.com', type: 'url', scope: 'app.example.com', engine: 'nuclei', status: 'open', check: 'missing-hsts', lastSeen: '2m ago' },
  { id: 'r5', name: 'audit-logging', type: 'Project', scope: 'gcp-prod', engine: 'prowler', status: 'manual', check: 'logging_sink_created', lastSeen: '1h ago' },
];
