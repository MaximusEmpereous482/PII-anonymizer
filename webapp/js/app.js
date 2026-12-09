/*
 * PII Anonymizer — визуализация: интерфейс и демо.
 * Работает офлайн (JS-зеркало движка) и с бэкендом webapp/server.py.
 */
(function () {
  'use strict';

  const $ = (sel, root) => (root || document).querySelector(sel);
  const $$ = (sel, root) => Array.from((root || document).querySelectorAll(sel));

  const TYPE_COLORS = {
    EMAIL: '#2e90ff',
    PHONE: '#4bb34b',
    PASSPORT: '#f5a623',
    SNILS: '#ff6b9a',
    INN: '#7b61ff',
    CREDIT_CARD: '#00a3c4',
    NAME: '#ff8a3d'
  };

  const SAMPLES = {
    contract:
      'Клиент Иван Петров, карта 4111 1111 1111 1111, почта ivan.petrov@example.com, ' +
      'тел +7 (999) 123-45-67, ИНН 7707083893, паспорт 4509 123456.',
    medical:
      'Пациент: гражданка Анна Смирнова, 1990 г.р. Полис 1234 5678 9012 3456, ' +
      'СНИЛС 112-233-445 95, телефон 8 999 123 45 67.',
    logs:
      '2026-12-10 12:00:01 INFO user=ivan.petrov@example.com ip=10.0.0.1 ' +
      'card=4111111111111111 order=1234567890'
  };

  const state = {
    enabled: new Set(PII.RULES.map((r) => r.name)),
    mode: 'offline',
    lastResult: null,
    timer: null,
    probeDone: false
  };

  const priorityOf = (name) => {
    const rule = PII.RULES.find((r) => r.name === name);
    return rule ? rule.priority : '—';
  };

  /* ---------- Утилиты ---------- */

  function escapeHtml(value) {
    return String(value)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function truncate(value, limit) {
    const text = String(value);
    return text.length > limit ? text.slice(0, limit - 1) + '…' : text;
  }

  function debounce(fn, delay) {
    return function () {
      const args = arguments;
      clearTimeout(state.timer);
      state.timer = setTimeout(() => fn.apply(null, args), delay);
    };
  }

  /* ---------- Чипы правил ---------- */

  function buildRuleChips() {
    const host = $('#rule-chips');
    if (!host) return;

    const ordered = PII.RULES.slice().sort((a, b) => a.priority - b.priority);
    host.innerHTML = ordered
      .map((rule) => {
        const color = TYPE_COLORS[rule.type] || '#0077ff';
        return (
          '<label class="rule-chip" title="' + escapeHtml(rule.hint || '') + '">' +
          '<input type="checkbox" value="' + escapeHtml(rule.name) + '" checked>' +
          '<span class="tick" aria-hidden="true"></span>' +
          '<span class="dot" style="background:' + color + '" aria-hidden="true"></span>' +
          escapeHtml(rule.label) +
          '<span class="prio" title="priority">' + rule.priority + '</span>' +
          '</label>'
        );
      })
      .join('');

    $$('input[type="checkbox"]', host).forEach((input) => {
      input.addEventListener('change', () => {
        if (input.checked) state.enabled.add(input.value);
        else state.enabled.delete(input.value);
        run({ live: true });
      });
    });
  }

  function syncChips() {
    $$('#rule-chips input[type="checkbox"]').forEach((input) => {
      input.checked = state.enabled.has(input.value);
    });
  }

  /* ---------- Бэкенд ---------- */

  async function probeBackend() {
    try {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 1200);
      const response = await fetch('api/demo/health', { signal: controller.signal });
      clearTimeout(timer);
      if (!response.ok) return false;
      const data = await response.json();
      return data && data.status === 'ok';
    } catch (error) {
      return false;
    }
  }

  async function runBackend(text) {
    const response = await fetch('api/demo/anonymize', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ text: text, rules: Array.from(state.enabled) })
    });
    if (!response.ok) throw new Error('HTTP ' + response.status);
    return response.json();
  }

  /* ---------- Запуск ---------- */

  async function run(options) {
    const opts = options || {};
    const text = $('#demo-input').value;

    if (!text.trim()) {
      renderEmpty();
      return;
    }

    if (state.mode === 'backend') {
      try {
        const started = performance.now();
        const payload = await runBackend(text);
        const roundtrip = Math.round(performance.now() - started);
        render(payload, 'backend', payload.processing_ms ?? roundtrip);
        return;
      } catch (error) {
        state.mode = 'offline';
        setEngineBadge('offline');
        showNotice('Бэкенд недоступен — считаю локальным зеркалом движка.');
      }
    }

    const started = performance.now();
    const result = PII.analyze(text, state.enabled, { source: 'js' });
    const elapsed = performance.now() - started;
    render(result, 'offline', Math.max(0.1, Math.round(elapsed * 10) / 10));
  }

  const runSoon = debounce(() => run({ live: true }), 320);

  /* ---------- Отрисовка ---------- */

  function setEngineBadge(mode) {
    const badge = $('#engine-badge');
    const label = $('#engine-label');
    if (!badge || !label) return;
    badge.dataset.mode = mode;
    if (mode === 'backend') {
      label.textContent = 'Python-движок';
      badge.title = 'Считает webapp/server.py — настоящий src/core';
    } else {
      label.textContent = 'JS-зеркало';
      badge.title = 'Считает браузерное зеркало движка (file:// или бэкенд не запущен)';
    }
  }

  function renderOutput(text, detections) {
    const host = $('#demo-output');
    if (!detections.length) {
      host.innerHTML = escapeHtml(text);
    } else {
      let html = '';
      let cursor = 0;
      detections.forEach((d) => {
        html += escapeHtml(text.slice(cursor, d.start));
        html +=
          '<mark class="hl hl-' + d.type.toLowerCase() + '" title="' +
          escapeHtml(d.type + ': ' + d.original) + '">' +
          escapeHtml(d.masked) +
          '</mark>';
        cursor = d.end;
      });
      html += escapeHtml(text.slice(cursor));
      host.innerHTML = html;
    }
    host.classList.remove('is-updated');
    void host.offsetWidth;
    host.classList.add('is-updated');
  }

  function render(payload, mode, ms) {
    const detections = (payload.detections || []).slice().sort((a, b) => a.start - b.start);
    const text = payload.original_text ?? payload.originalText ?? $('#demo-input').value;
    const rulesApplied = payload.rules_applied ?? payload.rulesApplied ?? 0;
    const trace = payload.trace || [];

    state.lastResult = payload;

    renderOutput(text, detections);
    $('#m-found').textContent = detections.length;
    $('#m-time').textContent = (ms ?? 0) + ' мс';
    $('#m-rules').textContent = rulesApplied;
    $('#m-mode').textContent = mode === 'backend' ? 'сервер' : 'браузер';
    setEngineBadge(mode);

    renderDetections(detections);
    renderTrace(trace);
  }

  function renderDetections(detections) {
    const body = $('#detections-body');
    const empty = $('#detections-empty');
    $('#det-count').textContent = detections.length;

    if (!detections.length) {
      body.innerHTML = '';
      empty.hidden = false;
      return;
    }

    empty.hidden = true;
    body.innerHTML = detections
      .map((d) => {
        const name = d.ruleName ?? d.rule_name;
        return (
          '<tr>' +
          '<td><span class="type-badge type-' + d.type + '">' + escapeHtml(d.type) + '</span></td>' +
          '<td><span class="rule-inline"><code>' + escapeHtml(name) + '</code>' +
          '<span class="prio-inline" title="priority">' + priorityOf(name) + '</span></span></td>' +
          '<td><code title="' + escapeHtml(d.original) + '">' + escapeHtml(d.original) + '</code></td>' +
          '<td><code title="' + escapeHtml(d.masked) + '">' + escapeHtml(d.masked) + '</code></td>' +
          '</tr>'
        );
      })
      .join('');
  }

  function renderTrace(trace) {
    const list = $('#trace-list');
    const empty = $('#trace-empty');
    $('#trace-count').textContent = trace.length;

    if (!trace.length) {
      list.innerHTML = '';
      empty.hidden = false;
      return;
    }

    empty.hidden = true;
    const kindLabel = {
      validator: 'валидатор',
      context: 'контекст',
      overlap: 'конфликт'
    };

    list.innerHTML = trace
      .slice(0, 8)
      .map((item) => {
        const name = item.ruleName ?? item.rule_name;
        const kind = kindLabel[item.status] || item.status;
        return (
          '<li class="trace-item">' +
          '<div class="trace-top">' +
          '<span class="trace-kind">' + escapeHtml(kind) + '</span>' +
          '<span>' + escapeHtml(name) + '</span>' +
          '</div>' +
          '<div class="trace-reason">' + escapeHtml(item.reason) + '</div>' +
          '<code title="' + escapeHtml(item.original) + '">' + escapeHtml(truncate(item.original, 60)) + '</code>' +
          '</li>'
        );
      })
      .join('');

    if (trace.length > 8) {
      list.innerHTML +=
        '<li class="trace-item"><div class="trace-reason">…и ещё ' +
        (trace.length - 8) +
        ' отсеянных кандидатов</div></li>';
    }
  }

  function renderEmpty() {
    $('#demo-output').textContent = 'Введите текст — здесь появится результат.';
    $('#m-found').textContent = '0';
    $('#m-time').textContent = '0 мс';
    $('#m-rules').textContent = String(state.enabled.size);
    $('#m-mode').textContent = state.mode === 'backend' ? 'сервер' : 'браузер';
    $('#det-count').textContent = '0';
    $('#trace-count').textContent = '0';
    $('#detections-body').innerHTML = '';
    $('#trace-list').innerHTML = '';
    $('#detections-empty').hidden = false;
    $('#trace-empty').hidden = false;
    state.lastResult = null;
  }

  let noticeTimer = null;
  function showNotice(message) {
    let host = $('#notice');
    if (!host) {
      host = document.createElement('div');
      host.id = 'notice';
      host.style.cssText =
        'position:fixed;left:50%;bottom:24px;transform:translateX(-50%);z-index:99;' +
        'background:#0b1220;color:#fff;font-size:13px;padding:10px 16px;border-radius:999px;' +
        'box-shadow:0 12px 30px -12px rgba(11,18,32,.6);max-width:90vw;';
      document.body.appendChild(host);
    }
    host.textContent = message;
    host.style.opacity = '1';
    clearTimeout(noticeTimer);
    noticeTimer = setTimeout(() => {
      host.style.opacity = '0';
      host.style.transition = 'opacity .3s ease';
    }, 3200);
  }

  /* ---------- Копирование ---------- */

  function copyText(value, button) {
    const done = () => {
      if (!button) return;
      const original = button.textContent;
      button.textContent = 'Скопировано';
      setTimeout(() => {
        button.textContent = original;
      }, 1600);
    };

    if (navigator.clipboard && window.isSecureContext) {
      navigator.clipboard.writeText(value).then(done).catch(() => fallbackCopy(value, done));
    } else {
      fallbackCopy(value, done);
    }
  }

  function fallbackCopy(value, done) {
    const area = document.createElement('textarea');
    area.value = value;
    area.style.position = 'fixed';
    area.style.opacity = '0';
    document.body.appendChild(area);
    area.select();
    try {
      document.execCommand('copy');
      done && done();
    } catch (error) {
      showNotice('Не удалось скопировать — выделите текст вручную.');
    }
    document.body.removeChild(area);
  }

  /* ---------- Схема ---------- */

  function initArch() {
    const detail = $('#arch-detail');
    if (!detail) return;

    $$('.node').forEach((node) => {
      node.addEventListener('click', () => {
        $$('.node').forEach((n) => n.classList.remove('is-active'));
        node.classList.add('is-active');
        detail.innerHTML =
          '<h4>' + escapeHtml(node.dataset.title || '') + '</h4>' +
          '<p>' + escapeHtml(node.dataset.desc || '') + '</p>';
      });
    });
  }

  /* ---------- Навигация и появление ---------- */

  function initReveal() {
    const items = $$('.reveal');
    if (!('IntersectionObserver' in window)) {
      items.forEach((item) => item.classList.add('is-visible'));
      return;
    }
    const observer = new IntersectionObserver(
      (entries) => {
        entries.forEach((entry) => {
          if (entry.isIntersecting) {
            entry.target.classList.add('is-visible');
            observer.unobserve(entry.target);
          }
        });
      },
      { threshold: 0.12, rootMargin: '0px 0px -40px 0px' }
    );
    items.forEach((item) => observer.observe(item));
  }

  function initNav() {
    const links = $$('.nav-link');
    const map = new Map();
    links.forEach((link) => {
      const id = link.getAttribute('href').slice(1);
      const section = document.getElementById(id);
      if (section) map.set(section, link);
    });

    if (!('IntersectionObserver' in window) || !map.size) return;

    const observer = new IntersectionObserver(
      (entries) => {
        entries.forEach((entry) => {
          if (entry.isIntersecting) {
            links.forEach((l) => l.classList.remove('is-active'));
            const link = map.get(entry.target);
            if (link) link.classList.add('is-active');
          }
        });
      },
      { rootMargin: '-45% 0px -50% 0px', threshold: 0 }
    );

    map.forEach((_, section) => observer.observe(section));
  }

  /* ---------- Инициализация ---------- */

  async function init() {
    buildRuleChips();
    initArch();
    initReveal();
    initNav();

    $('#demo-input').value = SAMPLES.contract;

    $$('#sample-chips .sample-chip').forEach((chip) => {
      chip.addEventListener('click', () => {
        const key = chip.dataset.sample;
        if (key === 'clear') {
          $('#demo-input').value = '';
          renderEmpty();
          $('#demo-input').focus();
          return;
        }
        if (SAMPLES[key]) {
          $('#demo-input').value = SAMPLES[key];
          run({ live: true });
        }
      });
    });

    $('#demo-input').addEventListener('input', runSoon);
    $('#demo-input').addEventListener('keydown', (event) => {
      if ((event.ctrlKey || event.metaKey) && event.key === 'Enter') {
        event.preventDefault();
        run({ live: true });
      }
    });

    $('#demo-run').addEventListener('click', () => run({ live: true }));

    $('#demo-reset').addEventListener('click', () => {
      state.enabled = new Set(PII.RULES.map((r) => r.name));
      syncChips();
      run({ live: true });
    });

    $('#demo-copy').addEventListener('click', (event) => {
      const value = $('#demo-output').textContent || '';
      if (value.trim()) copyText(value, event.currentTarget);
    });

    $$('.copy-btn').forEach((button) => {
      button.addEventListener('click', () => {
        const target = document.getElementById(button.dataset.copyTarget);
        if (target) copyText(target.textContent, button);
      });
    });

    if (await probeBackend()) {
      state.mode = 'backend';
      setEngineBadge('backend');
    } else {
      state.mode = 'offline';
      setEngineBadge('offline');
    }

    run({ live: true });
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
})();
