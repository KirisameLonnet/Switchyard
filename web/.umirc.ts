import { defineConfig } from 'umi';

export default defineConfig({
  routes: [
    { path: '/', redirect: '/login' },
    { path: '/login', component: 'login' },
    { path: '/subjects', component: 'inventory' },
    { path: '/nodes', component: 'inventory' },
    { path: '/policies', component: 'policies' },
    { path: '/objects', component: 'objects' },
    { path: '/egresses', component: 'egresses' },
    { path: '/egress-health', component: 'egress-health' },
    { path: '/audit', component: 'audit' },
    { path: '/site-conflicts', component: 'site-conflicts' },
    { path: '/site-conflicts/detail', component: 'site-conflict' },
    { path: '/settings', component: 'settings' },
    { path: '/installations', component: 'installations' },
  ],
  npmClient: 'npm',
  hash: true,
  esbuildMinifyIIFE: true,
  headScripts: ['/view-transition.js'],
  links: [{ rel: 'manifest', href: '/manifest.webmanifest' }],
  metas: [
    { name: 'viewport', content: 'width=device-width, initial-scale=1, viewport-fit=cover' },
    { name: 'theme-color', content: '#F4F5F9' },
    { name: 'referrer', content: 'no-referrer' },
    { 'http-equiv': 'Content-Security-Policy', content: "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; font-src 'self'; manifest-src 'self'; form-action 'self'; base-uri 'none'; object-src 'none'; frame-src 'none'" },
  ],
});
