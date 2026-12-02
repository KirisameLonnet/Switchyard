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
    { path: '/audit', component: 'audit' },
    { path: '/settings', component: 'settings' },
    { path: '/installations', component: 'installations' },
  ],
  npmClient: 'npm',
  hash: true,
  esbuildMinifyIIFE: true,
  metas: [
    { name: 'referrer', content: 'no-referrer' },
    { 'http-equiv': 'Content-Security-Policy', content: "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; font-src 'self'; form-action 'self'; base-uri 'none'; object-src 'none'; frame-src 'none'" },
  ],
});
