(function () {
  const root = document.documentElement;
  const saved = (() => {
    try { return localStorage.getItem('droidpilot-theme'); } catch { return null; }
  })();
  if (saved === 'light' || saved === 'dark') {
    root.setAttribute('data-theme', saved);
  } else {
    root.setAttribute('data-theme', 'dark');
  }

  document.querySelectorAll('[data-theme-toggle]').forEach((btn) => {
    const syncLabel = () => {
      const current = root.getAttribute('data-theme') || 'dark';
      btn.textContent = current === 'dark' ? 'Light theme' : 'Dark theme';
      btn.setAttribute('aria-pressed', String(current === 'light'));
    };
    syncLabel();
    btn.addEventListener('click', () => {
      const next = root.getAttribute('data-theme') === 'dark' ? 'light' : 'dark';
      root.setAttribute('data-theme', next);
      try { localStorage.setItem('droidpilot-theme', next); } catch {}
      syncLabel();
    });
  });

  document.querySelectorAll('.copy-btn').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const code = btn.parentElement?.querySelector('code')?.textContent || '';
      try {
        await navigator.clipboard.writeText(code);
        const orig = btn.textContent;
        btn.textContent = 'Copied';
        setTimeout(() => { btn.textContent = orig; }, 1400);
      } catch {
        btn.textContent = 'Copy manually';
      }
    });
  });

  const search = document.getElementById('docs-search');
  if (search) {
    const sections = Array.from(document.querySelectorAll('.doc-section'));
    const tocItems = Array.from(document.querySelectorAll('.toc-list li'));
    search.addEventListener('input', () => {
      const q = search.value.trim().toLowerCase();
      sections.forEach((sec) => {
        const hit = !q || sec.textContent.toLowerCase().includes(q);
        sec.style.display = hit ? '' : 'none';
      });
      tocItems.forEach((li) => {
        const link = li.querySelector('a');
        const targetId = link?.getAttribute('href')?.slice(1);
        const target = targetId ? document.getElementById(targetId) : null;
        li.style.display = !target || target.style.display !== 'none' ? '' : 'none';
      });
    });
  }
})();
