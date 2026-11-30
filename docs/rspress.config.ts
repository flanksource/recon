import * as path from 'node:path';
import { defineConfig } from '@rspress/core';

export default defineConfig({
  root: path.join(__dirname, 'content'),
  title: 'recon',
  description:
    'Attack-surface inventory, discovery, scanning and compliance benchmarks with reconctl.',
  lang: 'en',
  base: process.env.RECON_DOCS_BASE_PATH ?? '/',
  globalStyles: path.join(__dirname, 'theme/landing.css'),
  themeConfig: {
    darkMode: 'dark',
    socialLinks: [
      {
        icon: 'github',
        mode: 'link',
        content: 'https://github.com/flanksource/recon',
      },
    ],
    editLink: {
      docRepoBaseUrl: 'https://github.com/flanksource/recon/tree/main/docs/content',
    },
    footer: {
      message: 'recon — outside-in scanning and inside-out compliance in one inventory.',
    },
  },
});
