(() => {
  'use strict';
  const root = document.documentElement;
  const themeButtons = document.querySelectorAll('.theme-toggle');

  function setTheme(theme, save = false) {
    if (theme !== 'light' && theme !== 'dark') theme = 'light';
    root.dataset.theme = theme;
    themeButtons.forEach((button) => {
      const dark = theme === 'dark';
      button.setAttribute('aria-label', `Switch to ${dark ? 'light' : 'dark'} theme`);
      button.setAttribute('aria-pressed', dark ? 'true' : 'false');
      const glyph = button.querySelector('.theme-glyph');
      const label = button.querySelector('.theme-label');
      if (glyph) glyph.textContent = dark ? '☀' : '☾';
      if (label) label.textContent = dark ? 'Light theme' : 'Dark theme';
    });
    const themeColor = document.querySelector('meta[name="theme-color"]');
    if (themeColor) themeColor.content = theme === 'dark' ? '#111b1a' : '#f5f8f7';
    if (save) {
      try { localStorage.setItem('keynest-theme', theme); } catch (error) { /* Storage may be unavailable. */ }
    }
  }

  setTheme(root.dataset.theme || 'light');
  themeButtons.forEach((button) => button.addEventListener('click', () => {
    setTheme(root.dataset.theme === 'dark' ? 'light' : 'dark', true);
  }));
  window.addEventListener('storage', (event) => {
    if (event.key === 'keynest-theme' && event.newValue) setTheme(event.newValue);
  });
})();
