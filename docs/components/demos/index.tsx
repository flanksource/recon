import { lazy, Suspense, type ComponentType } from 'react';
import { NoSSR } from '@rspress/core/runtime';
import { ShadowFrame } from './ShadowFrame';

// Screens are client-only: they mount into a shadow root, and clicky-ui reaches
// for the DOM, so static generation renders an empty frame and the browser fills it.
const screens = {
  inventory: lazy(() => import('./screens').then((module) => ({ default: module.InventoryScreen }))),
  scans: lazy(() => import('./screens').then((module) => ({ default: module.ScansScreen }))),
  resources: lazy(() => import('./screens').then((module) => ({ default: module.ResourcesScreen }))),
  mute: lazy(() => import('./screens').then((module) => ({ default: module.MuteScreen }))),
} satisfies Record<string, ComponentType>;

export type ScreenName = keyof typeof screens;

export function Demo({ screen, label }: { screen: ScreenName; label: string }) {
  const Component = screens[screen];
  return (
    <NoSSR>
      <ShadowFrame label={label}>
        <Suspense fallback={null}>
          <Component />
        </Suspense>
      </ShadowFrame>
    </NoSSR>
  );
}
