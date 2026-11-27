// @live
// How recon works — fan-in/fan-out on the night theme, for the landing page.
// Hosts reach the inventory through discovery; provider contexts (cloud scopes)
// skip it, because they have no address to resolve. The inventory feeds the
// scanners, whose results become findings, current finding states and, when
// synced, Mission Control insights.
//
// Layout is inline styles: facet 0.1.75 bundles Tailwind v4 but only wires the
// Tailwind PostCSS plugin for v3, so a template's own utility classes are not
// generated. Render with: task docs:diagrams
import type { ComponentType, CSSProperties, ReactNode } from 'react';
import { Arrow, Diagram } from '@flanksource/facet';
import { Github, GoogleCloud, MissionControl, Nuclei, Prowler, Trivy } from '@flanksource/icons/mi';
import {
  UiGlobe,
  UiListTree,
  UiLock,
  UiNetwork,
  UiScan,
  UiSearch,
  UiShieldCheck,
  UiStack,
} from '@flanksource/clicky-ui/icons';

const NIGHT = {
  bg: '#0b1023',
  grid: 'rgba(148,163,184,0.07)',
  card: '#151b33',
  hub: '#11173a',
  edge: '#2a3354',
  text: '#f8fafc',
  muted: '#94a3b8',
  rail: '#6366f1',
  railEnd: '#a855f7',
  green: '#4ade80',
  purple: '#a78bfa',
  orange: '#fb923c',
};

const MONO = '"JetBrains Mono", "Fira Code", ui-monospace, monospace';
const SANS = 'Inter, ui-sans-serif, system-ui, sans-serif';

type Glyph = ComponentType<{ className?: string; style?: CSSProperties }>;

const row = (gap: number): CSSProperties => ({ display: 'flex', alignItems: 'center', gap });
const column = (gap: number): CSSProperties => ({ display: 'flex', flexDirection: 'column', gap });

function Card({ id, label, color, width, children }: { id: string; label: string; color: string; width: number; children: ReactNode }) {
  return (
    <div
      id={id}
      style={{ position: 'relative', width, padding: '22px 16px 16px', borderRadius: 12, border: `1px solid ${NIGHT.edge}`, backgroundColor: NIGHT.card }}
    >
      <span
        style={{
          position: 'absolute',
          top: -9,
          left: 12,
          padding: '0 6px',
          borderRadius: 4,
          backgroundColor: NIGHT.bg,
          color,
          fontFamily: MONO,
          fontSize: 10,
          fontWeight: 600,
          letterSpacing: '0.14em',
          textTransform: 'uppercase',
        }}
      >
        {label}
      </span>
      {children}
    </div>
  );
}

function Tile({ icon: Icon, label, color, brand }: { icon: Glyph; label: string; color: string; brand?: boolean }) {
  return (
    <div style={{ ...column(6), alignItems: 'center' }}>
      <span
        style={{
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'center',
          width: 40,
          height: 40,
          borderRadius: 8,
          backgroundColor: brand ? NIGHT.text : color,
          color: NIGHT.bg,
        }}
      >
        <Icon style={{ width: 24, height: 24 }} />
      </span>
      <span style={{ fontFamily: MONO, fontSize: 10, letterSpacing: '0.06em', textTransform: 'uppercase', color: NIGHT.muted }}>{label}</span>
    </div>
  );
}

function Title({ children }: { children: ReactNode }) {
  return <div style={{ marginBottom: 10, fontSize: 14, fontWeight: 600, color: NIGHT.text }}>{children}</div>;
}

function Line({ children }: { children: ReactNode }) {
  return <div style={{ fontSize: 12, lineHeight: 1.4, color: NIGHT.muted }}>{children}</div>;
}

function Chip({ children, color = NIGHT.muted }: { children: ReactNode; color?: string }) {
  return (
    <span style={{ padding: '2px 8px', borderRadius: 999, border: `1px solid ${NIGHT.edge}`, fontFamily: MONO, fontSize: 10, color }}>{children}</span>
  );
}

function Grid({ columns, children }: { columns: number; children: ReactNode }) {
  return <div style={{ display: 'grid', gridTemplateColumns: `repeat(${columns}, minmax(0, 1fr))`, columnGap: 8, rowGap: 12 }}>{children}</div>;
}

const CLASSES = ['public', 'prod', 'non-prod', 'internal', 'unclassified', 'deactivated'];
const STATES = ['open', 'resolved', 'muted', 'manual'];

const flow = (color: string, strokeWidth = 2) => ({ color, strokeWidth, dashness: { animation: 1 } });

export default function HowReconWorks() {
  return (
    <div
      style={{
        width: 1360,
        padding: '48px 40px',
        boxSizing: 'border-box',
        backgroundColor: NIGHT.bg,
        backgroundImage: `linear-gradient(${NIGHT.grid} 1px, transparent 1px), linear-gradient(90deg, ${NIGHT.grid} 1px, transparent 1px)`,
        backgroundSize: '28px 28px',
        fontFamily: SANS,
      }}
    >
      <Diagram className="relative">
        {(id) => (
          <>
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
              <div style={column(150)}>
                <Card id={id('hosts')} label="Hosts" color={NIGHT.green} width={196}>
                  <Title>Internet-facing hosts</Title>
                  <div style={{ ...row(14), marginBottom: 10 }}>
                    <Tile icon={UiGlobe} label="domains" color={NIGHT.green} />
                    <Tile icon={UiNetwork} label="CIDRs" color={NIGHT.green} />
                  </div>
                  <Line>Hostnames, domains and ranges you own</Line>
                </Card>
                <Card id={id('cloud')} label="Cloud scopes" color={NIGHT.green} width={196}>
                  <Title>Provider contexts</Title>
                  <div style={{ ...row(14), marginBottom: 10 }}>
                    <Tile icon={GoogleCloud} label="GCP" color={NIGHT.green} brand />
                    <Tile icon={Github} label="GitHub" color={NIGHT.green} brand />
                  </div>
                  <Line>Accounts, projects and organisations</Line>
                </Card>
              </div>

              <Card id={id('discovery')} label="Discovery" color={NIGHT.purple} width={224}>
                <Title>Keeps the inventory current</Title>
                <Grid columns={3}>
                  <Tile icon={UiSearch} label="subfinder" color={NIGHT.purple} />
                  <Tile icon={UiGlobe} label="dnsx" color={NIGHT.purple} />
                  <Tile icon={UiNetwork} label="naabu" color={NIGHT.purple} />
                  <Tile icon={UiScan} label="httpx" color={NIGHT.purple} />
                  <Tile icon={UiLock} label="tlsx" color={NIGHT.purple} />
                  <Tile icon={UiListTree} label="katana" color={NIGHT.purple} />
                </Grid>
              </Card>

              <div
                id={id('inventory')}
                style={{
                  ...column(12),
                  alignItems: 'center',
                  width: 210,
                  padding: '22px 18px',
                  borderRadius: 18,
                  border: `2px solid ${NIGHT.rail}`,
                  backgroundColor: NIGHT.hub,
                  boxShadow: `0 0 56px ${NIGHT.rail}55`,
                }}
              >
                <span
                  style={{
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'center',
                    width: 48,
                    height: 48,
                    borderRadius: 12,
                    backgroundImage: `linear-gradient(135deg, ${NIGHT.rail}, ${NIGHT.railEnd})`,
                  }}
                >
                  <UiStack style={{ width: 28, height: 28, color: NIGHT.text }} />
                </span>
                <div style={{ fontSize: 20, fontWeight: 700, color: NIGHT.text }}>Inventory</div>
                <div style={{ display: 'flex', flexWrap: 'wrap', justifyContent: 'center', gap: 4 }}>
                  {CLASSES.map((name) => (
                    <Chip key={name}>{name}</Chip>
                  ))}
                </div>
              </div>

              <Card id={id('scanners')} label="Scanners" color={NIGHT.orange} width={236}>
                <Title>Outside-in and inside-out</Title>
                <Grid columns={2}>
                  <Tile icon={Nuclei} label="nuclei" color={NIGHT.orange} brand />
                  <Tile icon={Trivy} label="trivy" color={NIGHT.orange} brand />
                  <Tile icon={Prowler} label="prowler" color={NIGHT.orange} brand />
                  <Tile icon={UiShieldCheck} label="inspec" color={NIGHT.orange} />
                </Grid>
              </Card>

              <div style={column(36)}>
                <Card id={id('findings')} label="Evidence" color={NIGHT.orange} width={220}>
                  <Title>Findings</Title>
                  <Line>Every engine in one OCSF Detection Finding shape</Line>
                </Card>
                <Card id={id('states')} label="Posture" color={NIGHT.green} width={220}>
                  <Title>Finding states</Title>
                  <div style={{ display: 'flex', flexWrap: 'wrap', gap: 4 }}>
                    {STATES.map((name) => (
                      <Chip key={name} color={NIGHT.text}>
                        {name}
                      </Chip>
                    ))}
                  </div>
                </Card>
                <Card id={id('mc')} label="Sync" color={NIGHT.purple} width={220}>
                  <div style={row(12)}>
                    <span style={{ display: 'flex', alignItems: 'center', justifyContent: 'center', width: 36, height: 36, borderRadius: 8, backgroundColor: NIGHT.text }}>
                      <MissionControl style={{ width: 24, height: 24 }} />
                    </span>
                    <div>
                      <div style={{ fontSize: 14, fontWeight: 600, color: NIGHT.text }}>Mission Control</div>
                      <Line>Insights on config items</Line>
                    </div>
                  </div>
                </Card>
              </div>
            </div>

            <Arrow from={id('hosts')} to={id('discovery')} startAnchor="right" endAnchor={{ position: 'left', offset: { y: -24 } }} {...flow(NIGHT.green)} />
            <Arrow from={id('discovery')} to={id('inventory')} startAnchor="right" endAnchor={{ position: 'left', offset: { y: -24 } }} {...flow(NIGHT.purple)} />
            <Arrow
              from={id('cloud')}
              to={id('inventory')}
              startAnchor="right"
              endAnchor="bottom"
              path="grid"
              gridBreak="100%"
              {...flow(NIGHT.green)}
              labels={{
                middle: (
                  <span style={{ padding: '1px 6px', borderRadius: 4, backgroundColor: NIGHT.bg, color: NIGHT.muted, fontFamily: MONO, fontSize: 10 }}>
                    skips discovery
                  </span>
                ),
              }}
            />
            <Arrow from={id('inventory')} to={id('scanners')} startAnchor="right" endAnchor="left" path="straight" {...flow(NIGHT.rail, 3)} />
            <Arrow from={id('scanners')} to={id('findings')} startAnchor="right" endAnchor="left" {...flow(NIGHT.orange)} />
            <Arrow from={id('findings')} to={id('states')} startAnchor="bottom" endAnchor="top" path="straight" color={NIGHT.green} strokeWidth={2} />
            <Arrow from={id('states')} to={id('mc')} startAnchor="bottom" endAnchor="top" path="straight" color={NIGHT.purple} strokeWidth={2} />
          </>
        )}
      </Diagram>
    </div>
  );
}
