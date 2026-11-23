import { defineConfig } from 'umi';

export default defineConfig({
  routes: [{ path: '/login', component: 'login' }],
  npmClient: 'npm',
  metas: [
    { name: 'referrer', content: 'no-referrer' },
    { 'http-equiv': 'Content-Security-Policy', content: "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; font-src 'self'; form-action 'self'; base-uri 'none'; object-src 'none'; frame-src 'none'" },
  ],
});
