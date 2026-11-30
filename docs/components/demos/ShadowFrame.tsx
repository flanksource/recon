import { createContext, useContext, useEffect, useRef, useState, type ReactNode } from 'react';
import { createPortal } from 'react-dom';
import clickyStyles from '@flanksource/clicky-ui/styles.css?inline';
import demoStyles from './demo.css?inline';

export type DemoTheme = 'light' | 'dark';

const ThemeContext = createContext<DemoTheme>('light');

// Components such as DataTable take an explicit theme rather than reading the
// surrounding tokens, so screens pass this through to them.
export function useDemoTheme(): DemoTheme {
  return useContext(ThemeContext);
}

// Mounts a redrawn screen in its own shadow root so clicky-ui's preflight and
// tokens style the demo without leaking into, or inheriting from, the Rspress theme.
// Rspress marks dark mode with a `dark` class on <html>; the frame follows it.
export function ShadowFrame({ label, children }: { label: string; children: ReactNode }) {
  const hostRef = useRef<HTMLDivElement>(null);
  const [mount, setMount] = useState<HTMLDivElement | null>(null);
  const [theme, setTheme] = useState<DemoTheme>('light');

  useEffect(() => {
    const host = hostRef.current;
    if (!host) return;
    const shadow = host.shadowRoot ?? host.attachShadow({ mode: 'open' });
    shadow.textContent = '';

    const style = document.createElement('style');
    style.textContent = `${clickyStyles}\n${demoStyles}`;
    const root = document.createElement('div');
    root.className = 'demo-root';
    root.dataset.density = 'comfortable';

    const syncTheme = () => {
      const next: DemoTheme = document.documentElement.classList.contains('dark') ? 'dark' : 'light';
      root.dataset.theme = next;
      root.classList.toggle('dark', next === 'dark');
      setTheme(next);
    };
    syncTheme();
    shadow.append(style, root);
    setMount(root);

    const observer = new MutationObserver(syncTheme);
    observer.observe(document.documentElement, { attributes: true, attributeFilter: ['class'] });
    return () => {
      observer.disconnect();
      setMount(null);
      shadow.textContent = '';
    };
  }, []);

  return (
    <div ref={hostRef} role="figure" aria-label={label} className="recon-demo-host">
      {mount ? createPortal(<ThemeContext.Provider value={theme}>{children}</ThemeContext.Provider>, mount) : null}
    </div>
  );
}
