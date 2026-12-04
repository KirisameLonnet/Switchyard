(() => {
  const keyboardNavigation = 'switchyard:keyboard-navigation';
  let active;
  let incoming;
  let findHeading;
  let keyboard = false;
  let viewport = [innerWidth, innerHeight];
  const root = document.documentElement;
  const headingSelector = '.sy-main > h1, .sy-main > .sy-page-head h1';
  const quiet = () => window.matchMedia('(prefers-reduced-motion: reduce)').matches || !!root.dataset.syResizing;
  function cancel() {
    active?.skipTransition();
    incoming?.cancel();
    findHeading?.disconnect();
  }

  function observe(transition) {
    active = transition;
    if (quiet()) cancel();
    void transition.finished.then(() => {
      if (active !== transition) return;
      active = undefined;
      delete root.dataset.syNavigationKeyboard;
    });
  }

  window.addEventListener('pageswap', event => {
    const { viewTransition, activation } = event;
    if (!viewTransition) return;
    const next = activation?.entry?.url;
    if (next && new URL(next).pathname === '/login') {
      viewTransition.skipTransition();
      return;
    }
    if (keyboard) sessionStorage.setItem(keyboardNavigation, String(Date.now()));
    observe(viewTransition);
  });
  window.addEventListener('pagereveal', event => {
    const { viewTransition } = event;
    const when = Number(sessionStorage.getItem(keyboardNavigation));
    sessionStorage.removeItem(keyboardNavigation);
    if (!viewTransition) return;
    viewport = [innerWidth, innerHeight];
    const fromKeyboard = Date.now() - when < 5000;
    if (fromKeyboard) root.dataset.syNavigationKeyboard = 'true';
    observe(viewTransition);
    if (quiet() || document.querySelector(headingSelector)) return;

    // Umi's route and its authorized contents can arrive after the snapshot.
    // Give the live destination the same entrance when the heading mounts late.
    const duration = window.matchMedia('(max-width: 767px)').matches ? 450 : fromKeyboard ? 200 : 280;
    findHeading = new MutationObserver(() => {
      const header = document.querySelector(headingSelector);
      const page = header?.closest('.sy-main');
      if (!page) return;
      findHeading?.disconnect();
      if (quiet()) return;
      incoming = page.animate([
        { opacity: 0, transform: 'translateY(8px)' },
        { opacity: 0, offset: 0.5 },
        { opacity: 1, transform: 'translateY(0)' },
      ], { duration, easing: 'cubic-bezier(.32, .72, 0, 1)' });
    });
    findHeading.observe(root, { childList: true, subtree: true });
  });
  window.navigation?.addEventListener('navigate', event => {
    // Umi normalizes the initial history entry with a same-URL replace.
    if (event.navigationType !== 'replace' || event.destination.url !== location.href) cancel();
  });
  window.addEventListener('pagehide', () => { incoming?.cancel(); findHeading?.disconnect(); });
  window.addEventListener('resize', () => {
    // Mobile browsers can emit an initial resize after pagereveal at the
    // same dimensions. Keep the entrance unless the viewport actually moved.
    if (viewport[0] === innerWidth && viewport[1] === innerHeight) return;
    viewport = [innerWidth, innerHeight];
    cancel();
  });
  window.addEventListener('click', event => {
    cancel();
    keyboard = event.detail === 0 && event.target instanceof Element && !!event.target.closest('a');
  }, true);
})();
