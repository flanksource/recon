import type { ComponentType, ReactNode } from 'react';
import { withBase } from '@rspress/core/runtime';
import { Nuclei, Prowler, Trivy } from '@flanksource/icons/mi';
import {
  UiBellSlash,
  UiGlobe,
  UiListTree,
  UiLock,
  UiNetwork,
  UiScan,
  UiSearch,
  UiShieldCheck,
  UiStack,
  UiSync,
  UiTerminal,
} from '@flanksource/clicky-ui/icons';
import { AnimatedGridPattern } from '../magicui/animated-grid-pattern';
import { AnimatedShinyText } from '../magicui/animated-shiny-text';
import { BorderBeam } from '../magicui/border-beam';
import { MagicCard } from '../magicui/magic-card';
import { Marquee } from '../magicui/marquee';
import { ShimmerButton } from '../magicui/shimmer-button';
import { cn } from '../magicui/utils';
import { DiagramFrame } from './DiagramFrame';

type Glyph = ComponentType<{ className?: string }>;

const ENGINES: { name: string; kind: string; icon: Glyph; brand?: boolean }[] = [
  { name: 'nuclei', kind: 'scan', icon: Nuclei, brand: true },
  { name: 'trivy', kind: 'scan', icon: Trivy, brand: true },
  { name: 'prowler', kind: 'scan', icon: Prowler, brand: true },
  { name: 'inspec', kind: 'scan', icon: UiShieldCheck },
  { name: 'subfinder', kind: 'discovery', icon: UiSearch },
  { name: 'dnsx', kind: 'discovery', icon: UiGlobe },
  { name: 'naabu', kind: 'discovery', icon: UiNetwork },
  { name: 'httpx', kind: 'discovery', icon: UiScan },
  { name: 'tlsx', kind: 'discovery', icon: UiLock },
  { name: 'katana', kind: 'discovery', icon: UiListTree },
];

const FEATURES: { title: string; body: string; href: string; icon: Glyph; className?: string }[] = [
  {
    title: 'One inventory, curated and observed',
    body: 'Every host and cloud scope is a classified, tagged target. Operators own the curated fields; discovery owns what it observed, so neither overwrites the other.',
    href: '/guide/inventory',
    icon: UiStack,
    className: 'md:col-span-2',
  },
  {
    title: 'Discovery that surfaces drift',
    body: 'New hosts arrive as unclassified with the safe profile — a review queue, not a surprise.',
    href: '/guide/discovery',
    icon: UiSearch,
  },
  {
    title: 'Fixed, not just unseen',
    body: 'Passing checks are recorded per resource, so a later run can say which findings it resolved.',
    href: '/guide/resources',
    icon: UiShieldCheck,
  },
  {
    title: 'Mute rules with visible reach',
    body: 'Select by check, resource, tag, severity or target, narrow with CEL over the OCSF finding, and preview what a rule would hide before saving it.',
    href: '/guide/muting',
    icon: UiBellSlash,
    className: 'md:col-span-2',
  },
  {
    title: 'Insights in Mission Control',
    body: 'Current finding states sync as stable insights on the config item they are about — never guessed when an identity is ambiguous.',
    href: '/guide/mission-control',
    icon: UiSync,
    className: 'md:col-span-2',
  },
  {
    title: 'CLI and API are one surface',
    body: 'Every reconctl command is also a REST operation with an OpenAPI description.',
    href: '/reference/http-api',
    icon: UiTerminal,
  },
];

const TERMINAL = [
  { prompt: true, text: 'reconctl target create host=app.example.com class=non-prod' },
  { prompt: true, text: 'reconctl scan --host app.example.com --profile safe' },
  { prompt: false, text: '# discovery → nuclei safe profile → findings' },
  { prompt: true, text: 'reconctl finding-state list --status open' },
  { prompt: true, text: 'reconctl mute preview accepted-open-redirect' },
];

function Section({ eyebrow, title, intro, children }: { eyebrow: string; title: string; intro?: ReactNode; children: ReactNode }) {
  return (
    <section className="mx-auto w-full max-w-6xl px-6 py-20">
      <div className="mb-10 max-w-3xl">
        <div className="mb-3 font-mono text-xs font-semibold tracking-[0.18em] text-night-purple uppercase">{eyebrow}</div>
        <h2 className="text-3xl font-semibold tracking-tight text-night-text md:text-4xl">{title}</h2>
        {intro ? <p className="mt-4 text-lg leading-relaxed text-night-muted">{intro}</p> : null}
      </div>
      {children}
    </section>
  );
}

function Hero() {
  return (
    <header className="relative overflow-hidden border-b border-night-edge">
      <AnimatedGridPattern
        numSquares={36}
        maxOpacity={0.18}
        duration={3}
        className="fill-night-rail/40 stroke-night-edge [mask-image:radial-gradient(900px_circle_at_center,white,transparent)]"
      />
      <div className="pointer-events-none absolute -top-40 left-1/2 h-[480px] w-[880px] -translate-x-1/2 rounded-full bg-night-rail/25 blur-[120px]" />
      <div className="relative mx-auto grid max-w-6xl items-center gap-14 px-6 pt-24 pb-20 lg:grid-cols-[1.1fr_1fr]">
        <div>
          <div className="mb-6 inline-flex rounded-full border border-night-edge bg-night-card/80 px-4 py-1.5 text-sm">
            <AnimatedShinyText className="mx-0 text-night-muted/80 dark:text-night-muted/80">
              Outside-in scanning · inside-out compliance
            </AnimatedShinyText>
          </div>
          <h1 className="text-4xl leading-[1.1] font-bold tracking-tight text-night-text md:text-6xl">
            Know what an attacker sees{' '}
            <span className="bg-linear-to-r from-night-rail to-night-rail-end bg-clip-text text-transparent">and whether it is fixed.</span>
          </h1>
          <p className="mt-6 max-w-xl text-lg leading-relaxed text-night-muted">
            recon keeps one inventory of internet-facing hosts and cloud accounts current with discovery, checks it with nuclei, Trivy,
            Prowler and CIS benchmarks, and tracks every finding until it is resolved or deliberately accepted.
          </p>
          <div className="mt-10 flex flex-wrap items-center gap-4">
            <ShimmerButton href={withBase('/guide/quick-start')} background="linear-gradient(135deg,#6366f1,#a855f7)" className="text-base font-semibold">
              Quick start
            </ShimmerButton>
            <a
              href={withBase('/guide/')}
              className="rounded-full border border-night-edge px-6 py-3 text-base font-medium text-night-text no-underline transition-colors hover:border-night-rail hover:bg-night-card"
            >
              Read the guide
            </a>
          </div>
        </div>
        <div className="relative overflow-hidden rounded-2xl border border-night-edge bg-night-card shadow-2xl shadow-night-rail/10">
          <div className="flex items-center gap-2 border-b border-night-edge px-4 py-3">
            <span className="h-2.5 w-2.5 rounded-full bg-night-edge" />
            <span className="h-2.5 w-2.5 rounded-full bg-night-edge" />
            <span className="h-2.5 w-2.5 rounded-full bg-night-edge" />
            <span className="ml-2 font-mono text-xs text-night-muted">reconctl</span>
          </div>
          <pre className="m-0 overflow-x-auto bg-transparent p-5 font-mono text-[13px] leading-7">
            {TERMINAL.map((line) => (
              <div key={line.text} className={line.prompt ? 'text-night-text' : 'text-night-muted'}>
                {line.prompt ? <span className="mr-2 text-night-green">$</span> : null}
                {line.text}
              </div>
            ))}
          </pre>
          <BorderBeam size={120} duration={9} colorFrom="#6366f1" colorTo="#a855f7" borderWidth={1.5} />
        </div>
      </div>
    </header>
  );
}

function EngineMarquee() {
  return (
    <div className="relative border-b border-night-edge py-8">
      <Marquee pauseOnHover className="[--duration:36s]">
        {ENGINES.map(({ name, kind, icon: Icon, brand }) => (
          <div key={name} className="flex items-center gap-3 rounded-xl border border-night-edge bg-night-card px-4 py-2.5">
            <span
              className={cn(
                'flex h-8 w-8 items-center justify-center rounded-lg',
                brand ? 'bg-night-text' : kind === 'scan' ? 'bg-night-orange text-night' : 'bg-night-purple text-night',
              )}
            >
              <Icon className="h-5 w-5" />
            </span>
            <span className="font-mono text-sm text-night-text">{name}</span>
            <span className="font-mono text-[10px] tracking-wider text-night-muted uppercase">{kind}</span>
          </div>
        ))}
      </Marquee>
      <div className="pointer-events-none absolute inset-y-0 left-0 w-24 bg-linear-to-r from-night" />
      <div className="pointer-events-none absolute inset-y-0 right-0 w-24 bg-linear-to-l from-night" />
    </div>
  );
}

function Features() {
  return (
    <div className="grid gap-4 md:grid-cols-3">
      {FEATURES.map(({ title, body, href, icon: Icon, className }) => (
        <a key={title} href={withBase(href)} className={cn('group block rounded-2xl no-underline', className)}>
          <MagicCard className="h-full rounded-2xl" gradientColor="#1b2350" gradientFrom="#6366f1" gradientTo="#a855f7">
            <div className="flex h-full flex-col gap-3 p-6">
              <span className="flex h-10 w-10 items-center justify-center rounded-xl bg-night-rail/15 text-night-purple">
                <Icon className="h-5 w-5" />
              </span>
              <h3 className="m-0 text-lg font-semibold text-night-text">{title}</h3>
              <p className="m-0 leading-relaxed text-night-muted">{body}</p>
              <span className="mt-auto pt-2 text-sm font-medium text-night-purple transition-transform group-hover:translate-x-1">Learn more →</span>
            </div>
          </MagicCard>
        </a>
      ))}
    </div>
  );
}

function Directions() {
  const sides = [
    {
      label: 'Outside-in',
      color: 'text-night-green',
      title: 'What an unauthenticated attacker reaches',
      body: 'nuclei checks TLS, headers, cookies, redirects, exposed control planes and cloud metadata against every endpoint discovery found. Trivy covers images, repositories and directories.',
      href: '/guide/scanning',
    },
    {
      label: 'Inside-out',
      color: 'text-night-orange',
      title: 'Whether the account behind it is configured correctly',
      body: 'Prowler runs provider-native checks and CINC Auditor runs CIS benchmarks against provider contexts, reading the cloud’s own APIs with credentials recon never handles.',
      href: '/guide/compliance',
    },
  ];
  return (
    <div className="grid gap-4 md:grid-cols-2">
      {sides.map((side) => (
        <a key={side.label} href={withBase(side.href)} className="rounded-2xl border border-night-edge bg-night-card p-8 no-underline transition-colors hover:border-night-rail">
          <div className={cn('mb-3 font-mono text-xs font-semibold tracking-[0.18em] uppercase', side.color)}>{side.label}</div>
          <h3 className="m-0 text-xl font-semibold text-night-text">{side.title}</h3>
          <p className="mt-3 mb-0 leading-relaxed text-night-muted">{side.body}</p>
        </a>
      ))}
    </div>
  );
}

function CallToAction() {
  return (
    <section className="mx-auto w-full max-w-6xl px-6 pb-24">
      <div className="relative overflow-hidden rounded-3xl border border-night-edge bg-linear-to-br from-night-card to-night px-8 py-16 text-center">
        <div className="pointer-events-none absolute -bottom-32 left-1/2 h-72 w-[640px] -translate-x-1/2 rounded-full bg-night-rail-end/20 blur-[100px]" />
        <h2 className="relative text-3xl font-semibold text-night-text md:text-4xl">Scan your first target in five steps</h2>
        <p className="relative mx-auto mt-4 max-w-2xl text-lg text-night-muted">
          Add a host, discover it, run the safe profile, read what is still open and accept what you mean to — in the UI or on the CLI.
        </p>
        <div className="relative mt-8 flex justify-center">
          <ShimmerButton href={withBase('/guide/quick-start')} background="linear-gradient(135deg,#6366f1,#a855f7)" className="text-base font-semibold">
            Start the quick start
          </ShimmerButton>
        </div>
        <BorderBeam size={160} duration={12} colorFrom="#4ade80" colorTo="#6366f1" />
      </div>
    </section>
  );
}

export function Landing() {
  return (
    <div className="recon-landing min-h-screen bg-night text-night-text">
      <Hero />
      <EngineMarquee />
      <Section
        eyebrow="How it works"
        title="Discovery feeds the inventory, the inventory feeds the scanners"
        intro="Hosts are resolved, port-scanned and probed before anything is scanned. Cloud scopes have no address, so they go straight to the provider-native engines. Every result lands as an OCSF finding and a current state per resource."
      >
        <DiagramFrame src="/diagrams/how-recon-works.html" width={1360} title="How recon works: hosts and cloud scopes flow through discovery and the inventory to the scanners, findings, finding states and Mission Control" />
      </Section>
      <Section eyebrow="Two directions" title="Check the surface and the account behind it">
        <Directions />
      </Section>
      <Section eyebrow="Built for triage" title="From a scan result to a decision">
        <Features />
      </Section>
      <CallToAction />
    </div>
  );
}
