'use strict';

(() => {
  const key = 'droynis-theme';
  let choice;
  try { choice = localStorage.getItem(key); } catch {}
  function update() {
    const dark = choice !== 'light';
    document.documentElement.dataset.theme = dark ? 'dark' : 'light';
    const button = document.querySelector('.theme-switch');
    if (button) {
      button.setAttribute('aria-pressed', String(dark));
      button.firstElementChild.textContent = dark ? '☀' : '☾';
      button.title = dark ? 'Switch to light theme' : 'Switch to dark theme';
    }
    const meta = document.querySelector('meta[name="theme-color"]');
    if (meta) meta.content = dark ? '#141d39' : '#243ebb';
  }
  update();
  document.addEventListener('DOMContentLoaded', () => {
    update();
    document.querySelector('.theme-switch').addEventListener('click', () => {
      choice = document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark';
      try { localStorage.setItem(key, choice); } catch {}
      update();
    });
  });
})();
