/* ===========================================================================
   Nu0vo Security Audit Docs · Application logic
   ---------------------------------------------------------------------------
   Zero dependencies, no build step. Same shell behaviour as the Nu0vo docs:
   - hash routing with English slugs
   - dark / light theme persisted in localStorage
   - sliding sidebar indicator, mobile drawer
   - scroll progress bar, sticky header shadow
   - reveal-on-scroll, code copy buttons, prev/next pager, stat count-up
   All motion touches transform / opacity only and honours prefers-reduced-motion.
   =========================================================================== */

(function () {
  'use strict';

  const ROUTES = [
    { slug: 'overview',      page: 'overview',     title: '概览' },
    { slug: 'installation',  page: 'install',      title: '安装' },
    { slug: 'quick-start',   page: 'quickstart',   title: '快速开始' },
    { slug: 'architecture',  page: 'architecture', title: '工作原理' },
    { slug: 'approval',      page: 'approval',     title: '审批机制' },
    { slug: 'mcp-tools',     page: 'tools',        title: 'MCP 工具' },
    { slug: 'configuration', page: 'config',       title: '配置项' },
    { slug: 'scope',         page: 'scope',        title: '范围与恢复' },
    { slug: 'lifecycle',     page: 'lifecycle',    title: '复核与导出' },
    { slug: 'security',      page: 'security',     title: '安全模型' },
    { slug: 'testing',       page: 'testing',      title: '测试与自审' },
    { slug: 'limits',        page: 'limits',       title: '当前限制' },
  ];

  const $ = function (s, r) { return (r || document).querySelector(s); };
  const $$ = function (s, r) { return Array.from((r || document).querySelectorAll(s)); };
  const THEME_KEY = 'nu0vo-doc-theme';
  const REDUCED = window.matchMedia
    ? window.matchMedia('(prefers-reduced-motion: reduce)').matches
    : false;

  let activePage = null;
  let switchTimer = null;

  /* ---------- Routing ---------- */
  function slugFromHash() {
    const h = (location.hash || '').replace(/^#\/?/, '').split('?')[0].trim();
    return (h || 'overview').replace(/\/$/, '') || 'overview';
  }

  function routeOf(slug) {
    return ROUTES.find(function (r) { return r.slug === slug; }) || ROUTES[0];
  }

  /* ---------- Theme ---------- */
  function applyTheme(theme) {
    const light = theme === 'light';
    document.documentElement.setAttribute('data-theme', light ? 'light' : 'dark');
    const btn = $('#themeBtn');
    if (btn) {
      btn.setAttribute('aria-label', light ? '切换到深色' : '切换到浅色');
      btn.title = light ? '切换到深色' : '切换到浅色';
      const moon = $('.ico-moon', btn);
      const sun = $('.ico-sun', btn);
      if (moon) moon.style.display = light ? 'none' : '';
      if (sun) sun.style.display = light ? '' : 'none';
    }
  }

  function initTheme() {
    let saved = null;
    try { saved = localStorage.getItem(THEME_KEY); } catch (e) {}
    applyTheme(saved === 'light' ? 'light' : 'dark');
    const btn = $('#themeBtn');
    if (btn) {
      btn.addEventListener('click', function () {
        const cur = document.documentElement.getAttribute('data-theme');
        const next = cur === 'light' ? 'dark' : 'light';
        try { localStorage.setItem(THEME_KEY, next); } catch (e) {}
        applyTheme(next);
        moveIndicator();
      });
    }
  }

  /* ---------- Drawer ---------- */
  function openDrawer() {
    const sb = $('#sidebar');
    const scrim = $('#scrim');
    const btn = $('#menuBtn');
    if (sb) sb.classList.add('open');
    if (scrim) scrim.classList.add('show');
    if (btn) btn.setAttribute('aria-expanded', 'true');
  }

  function closeDrawer() {
    const sb = $('#sidebar');
    const scrim = $('#scrim');
    const btn = $('#menuBtn');
    if (sb) sb.classList.remove('open');
    if (scrim) scrim.classList.remove('show');
    if (btn) btn.setAttribute('aria-expanded', 'false');
  }

  function initDrawer() {
    const btn = $('#menuBtn');
    if (btn) {
      btn.addEventListener('click', function () {
        const sb = $('#sidebar');
        if (sb && sb.classList.contains('open')) closeDrawer();
        else openDrawer();
      });
    }
    const scrim = $('#scrim');
    if (scrim) scrim.addEventListener('click', closeDrawer);
    document.addEventListener('keydown', function (e) {
      if (e.key === 'Escape') closeDrawer();
    });
  }

  /* ---------- Scroll effects ---------- */
  function initScrollFx() {
    const bar = $('#progressBar');
    const header = $('.header');
    const onScroll = function () {
      const doc = document.documentElement;
      const max = doc.scrollHeight - doc.clientHeight;
      const p = max > 0 ? Math.min(1, doc.scrollTop / max) : 0;
      if (bar) bar.style.transform = 'scaleX(' + p + ')';
      if (header) header.classList.toggle('scrolled', doc.scrollTop > 4);
    };
    window.addEventListener('scroll', onScroll, { passive: true });
    window.addEventListener('resize', onScroll);
    onScroll();
  }

  /* ---------- Reveal on scroll ---------- */
  let revealObserver = null;
  function observeReveals(root) {
    const items = $$('.reveal', root || document).filter(function (el) {
      return !el.classList.contains('in');
    });
    if (!items.length) return;
    if (REDUCED || typeof IntersectionObserver === 'undefined') {
      items.forEach(function (el) { el.classList.add('in'); });
      return;
    }
    if (!revealObserver) {
      revealObserver = new IntersectionObserver(function (entries) {
        entries.forEach(function (en) {
          if (en.isIntersecting) {
            en.target.classList.add('in');
            revealObserver.unobserve(en.target);
          }
        });
      }, { threshold: 0.12 });
    }
    items.forEach(function (el) { revealObserver.observe(el); });
  }

  /* ---------- Stat count-up ---------- */
  function countUp(root) {
    $$('.stat[data-count]', root || document).forEach(function (el) {
      if (el.dataset.counted === '1') return;
      el.dataset.counted = '1';
      const target = parseFloat(el.dataset.count);
      const suffix = el.dataset.suffix || '';
      const out = $('.stat-value', el);
      if (!out || isNaN(target)) return;
      if (REDUCED) { out.textContent = target + suffix; return; }
      const start = performance.now();
      const dur = 900;
      const tick = function (now) {
        const t = Math.min(1, (now - start) / dur);
        const eased = 1 - Math.pow(1 - t, 3);
        const val = target * eased;
        out.textContent = (target % 1 === 0 ? Math.round(val) : val.toFixed(1)) + suffix;
        if (t < 1) requestAnimationFrame(tick);
      };
      requestAnimationFrame(tick);
    });
  }

  /* ---------- Sidebar indicator ---------- */
  function moveIndicator() {
    const bar = $('#navIndicator');
    const active = $('.nav-link.active');
    const sidebar = $('#sidebar');
    if (!bar || !active || !sidebar) return;
    const sr = sidebar.getBoundingClientRect();
    const ar = active.getBoundingClientRect();
    if (ar.height === 0) { bar.style.opacity = '0'; return; }
    bar.style.transform = 'translateY(' + (ar.top - sr.top + sidebar.scrollTop) + 'px)';
    bar.style.height = ar.height + 'px';
    bar.style.opacity = '1';
  }

  /* ---------- Code copy buttons ---------- */
  const COPY_ICON =
    '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" ' +
    'stroke-linecap="round" stroke-linejoin="round"><rect x="9" y="9" width="13" height="13" rx="2"/>' +
    '<path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>';
  const CHECK_ICON =
    '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" ' +
    'stroke-linecap="round" stroke-linejoin="round"><path d="M20 6L9 17l-5-5"/></svg>';

  function copyText(text) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      return navigator.clipboard.writeText(text);
    }
    return new Promise(function (resolve, reject) {
      try {
        const ta = document.createElement('textarea');
        ta.value = text;
        ta.style.position = 'fixed';
        ta.style.opacity = '0';
        document.body.appendChild(ta);
        ta.select();
        document.execCommand('copy');
        document.body.removeChild(ta);
        resolve();
      } catch (e) { reject(e); }
    });
  }

  function decorateCodeBlocks(host) {
    $$('pre', host).forEach(function (pre) {
      if (pre.dataset.decorated) return;
      pre.dataset.decorated = '1';
      const btn = document.createElement('button');
      btn.className = 'copy-btn';
      btn.type = 'button';
      btn.setAttribute('aria-label', '复制代码');
      btn.innerHTML = COPY_ICON;
      btn.addEventListener('click', function () {
        const code = pre.querySelector('code');
        const text = (code ? code.textContent : pre.textContent) || '';
        copyText(text).then(function () {
          btn.classList.add('copied');
          btn.innerHTML = CHECK_ICON;
          setTimeout(function () {
            btn.classList.remove('copied');
            btn.innerHTML = COPY_ICON;
          }, 1400);
        }).catch(function () {});
      });
      pre.appendChild(btn);
    });
  }

  /* ---------- Prev/next pager ---------- */
  function buildPager(route) {
    const slot = $('#pagerSlot');
    if (!slot) return;
    const idx = ROUTES.indexOf(route);
    const prev = ROUTES[idx - 1];
    const next = ROUTES[idx + 1];
    slot.innerHTML = '';
    if (!prev && !next) return;

    const nav = document.createElement('nav');
    nav.className = 'pager';

    const left = prev
      ? '<a href="#/' + prev.slug + '"><span class="dir"><svg viewBox="0 0 24 24" fill="none" ' +
        'stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">' +
        '<path d="M19 12H5M12 19l-7-7 7-7"/></svg>上一页</span><span class="name">' + prev.title + '</span></a>'
      : '<span class="spacer"></span>';
    nav.insertAdjacentHTML('beforeend', left);

    if (next) {
      nav.insertAdjacentHTML(
        'beforeend',
        '<a class="next" href="#/' + next.slug + '"><span class="dir">下一页' +
          '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" ' +
          'stroke-linecap="round" stroke-linejoin="round"><path d="M5 12h14M12 5l7 7-7 7"/></svg>' +
          '</span><span class="name">' + next.title + '</span></a>'
      );
    }
    slot.appendChild(nav);
    if (!REDUCED) {
      slot.classList.remove('pager-in');
      void slot.offsetWidth;
      slot.classList.add('pager-in');
    }
  }

  /* ---------- Page animation ---------- */
  function animateContent(host) {
    if (REDUCED) return;
    const items = $$(
      ':scope > h1, :scope > .lead, :scope > h2, :scope > h3, ' +
      ':scope > p, :scope > pre, :scope > .table-wrap, :scope > .callout, ' +
      ':scope > .cards, :scope > .stats, :scope > ul, :scope > ol, ' +
      ':scope > .hero > *, :scope > .card, :scope > .stat',
      host
    );
    items.forEach(function (el, i) {
      el.classList.remove('anim-in');
      el.style.animationDelay = Math.min(i * 26, 340) + 'ms';
      void el.offsetWidth;
      el.classList.add('anim-in');
    });
  }

  function activate(slug) {
    const route = routeOf(slug);
    const target = $('#page-' + route.page) || $('#page-overview');

    $$('.nav-link').forEach(function (a) {
      const s = (a.getAttribute('href') || '').replace(/^#\/?/, '').split('?')[0];
      a.classList.toggle('active', s === route.slug);
    });
    moveIndicator();
    window.scrollTo({ top: 0, behavior: 'auto' });

    const old = activePage;
    activePage = target;
    document.title = route.title + ' | Nu0vo Security Audit Docs';

    if (old === target) {
      buildPager(route);
      animateContent(target);
      return;
    }

    clearTimeout(switchTimer);
    const reveal = function () {
      target.hidden = false;
      if (!REDUCED) {
        target.classList.add('page-enter');
        void target.offsetWidth;
        switchTimer = setTimeout(function () {
          target.classList.remove('page-enter');
        }, 420);
      }
      animateContent(target);
      buildPager(route);
      decorateCodeBlocks(target);
      observeReveals(target);
      countUp(target);
      moveIndicator();
    };

    if (old && !REDUCED) {
      old.classList.add('page-exit');
      switchTimer = setTimeout(function () {
        old.hidden = true;
        old.classList.remove('page-exit');
        reveal();
      }, 150);
    } else {
      if (old) { old.hidden = true; old.classList.remove('page-exit'); }
      reveal();
    }
    closeDrawer();
  }

  /* ---------- Boot ---------- */
  function boot() {
    initTheme();
    initDrawer();
    initScrollFx();
    observeReveals(document);
    window.addEventListener('hashchange', function () { activate(slugFromHash()); });
    window.addEventListener('resize', moveIndicator);
    activate(slugFromHash());
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', boot);
  } else {
    boot();
  }
})();
