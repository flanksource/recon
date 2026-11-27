import type { ReactNode } from 'react';

// The admin app's top-level tabs, in the order app/src/App.tsx declares them.
const NAV = ['Inventory', 'Resources', 'Findings', 'Scans', 'Reports', 'Profiles', 'Templates', 'Mutes'] as const;
export type NavTab = (typeof NAV)[number];

export type Callout = { title?: string; body: ReactNode };

// Screen draws one recon page inside browser chrome, with its instructions
// pulled out into a numbered gutter. Place <Marker n={i} /> beside the control
// each callout describes; numbering follows the callouts array, starting at 1.
export function Screen({
  route,
  tab,
  callouts,
  children,
}: {
  route: string;
  tab: NavTab;
  callouts: Callout[];
  children: ReactNode;
}) {
  return (
    <div className="demo-annotated">
      <div className="demo-browser">
        <div className="demo-browser__bar">
          <span className="demo-browser__dots" aria-hidden>
            <i />
            <i />
            <i />
          </span>
          <span className="demo-browser__url">localhost:8280{route}</span>
        </div>
        <header className="demo-app__header">
          <span className="demo-app__brand">recon</span>
          <nav className="demo-app__nav">
            {NAV.map((name) => (
              <span key={name} className={name === tab ? 'demo-app__tab demo-app__tab--active' : 'demo-app__tab'}>
                {name}
              </span>
            ))}
          </nav>
        </header>
        <div className="demo-app__body">{children}</div>
      </div>
      <ol className="demo-callouts">
        {callouts.map((callout, index) => (
          <li key={index} className="demo-callout">
            <Marker n={index + 1} />
            <div>
              {callout.title ? <div className="demo-callout__title">{callout.title}</div> : null}
              <div className="demo-callout__body">{callout.body}</div>
            </div>
          </li>
        ))}
      </ol>
    </div>
  );
}

export function Marker({ n }: { n: number }) {
  return (
    <span className="demo-marker" aria-label={`Callout ${n}`}>
      {n}
    </span>
  );
}

export function Toolbar({ children }: { children: ReactNode }) {
  return <div className="demo-toolbar">{children}</div>;
}
