/*
 * PII Anonymizer — визуализация движка.
 *
 * Это браузерное зеркало src/core/*: те же правила, валидаторы, контекстные
 * проверки, разрешение пересечений по priority и стратегии маскирования.
 * Нужно, чтобы демо работало статически (file://) без запуска сервиса.
 * При запущенном webapp/server.py интерфейс использует настоящий Python-движок.
 */
(function (global) {
  'use strict';

  /* ---------- SHA-256 (синхронный, для детерминированных псевдонимов) ---------- */

  const K = new Uint32Array([
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
  ]);

  const rotr = (x, n) => (x >>> n) | (x << (32 - n));

  function toBytes(data) {
    if (typeof data === 'string') return new TextEncoder().encode(data);
    if (data instanceof Uint8Array) return data;
    return new Uint8Array(data);
  }

  function sha256(data) {
    const bytes = toBytes(data);
    const len = bytes.length;
    const total = (((len + 8) >> 6) + 1) << 6;
    const buf = new Uint8Array(total);
    buf.set(bytes);
    buf[len] = 0x80;

    const view = new DataView(buf.buffer);
    const bits = len * 8;
    view.setUint32(total - 8, Math.floor(bits / 0x100000000));
    view.setUint32(total - 4, bits >>> 0);

    const H = new Uint32Array([
      0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
      0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
    ]);
    const W = new Uint32Array(64);

    for (let offset = 0; offset < total; offset += 64) {
      for (let t = 0; t < 16; t++) W[t] = view.getUint32(offset + t * 4);
      for (let t = 16; t < 64; t++) {
        const s0 = rotr(W[t - 15], 7) ^ rotr(W[t - 15], 18) ^ (W[t - 15] >>> 3);
        const s1 = rotr(W[t - 2], 17) ^ rotr(W[t - 2], 19) ^ (W[t - 2] >>> 10);
        W[t] = (W[t - 16] + s0 + W[t - 7] + s1) >>> 0;
      }

      let a = H[0], b = H[1], c = H[2], d = H[3];
      let e = H[4], f = H[5], g = H[6], h = H[7];

      for (let t = 0; t < 64; t++) {
        const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
        const ch = (e & f) ^ (~e & g);
        const t1 = (h + S1 + ch + K[t] + W[t]) >>> 0;
        const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
        const maj = (a & b) ^ (a & c) ^ (b & c);
        const t2 = (S0 + maj) >>> 0;
        h = g; g = f; f = e;
        e = (d + t1) >>> 0;
        d = c; c = b; b = a;
        a = (t1 + t2) >>> 0;
      }

      H[0] = (H[0] + a) >>> 0; H[1] = (H[1] + b) >>> 0;
      H[2] = (H[2] + c) >>> 0; H[3] = (H[3] + d) >>> 0;
      H[4] = (H[4] + e) >>> 0; H[5] = (H[5] + f) >>> 0;
      H[6] = (H[6] + g) >>> 0; H[7] = (H[7] + h) >>> 0;
    }

    return Array.from(H).map((x) => x.toString(16).padStart(8, '0')).join('');
  }

  /* ---------- Правила (зеркало DEFAULT_RULES из src/db/crud.py) ---------- */

  const B_START = '(?<![\\p{L}\\p{N}_])';
  const B_END = '(?![\\p{L}\\p{N}_])';

  const RULES = [
    {
      id: 1, name: 'email', label: 'E-mail', type: 'EMAIL', priority: 10,
      mask: 'EMAIL', maskLabel: 'EMAIL',
      pattern: /[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g,
      hint: 'Адрес электронной почты: оставляем первый символ и домен.'
    },
    {
      id: 2, name: 'phone_ru', label: 'Телефон', type: 'PHONE', priority: 20,
      mask: 'PHONE', maskLabel: 'PHONE · 4 + 2', config: { keep_prefix: 4, keep_suffix: 2 },
      pattern: new RegExp('\\+?\\d[\\d\\s()-]{8,}\\d', 'g'),
      validators: ['phone_ru'],
      hint: 'Российский номер: проверяем формат, сохраняем префикс и последние две цифры.'
    },
    {
      id: 3, name: 'passport_rf', label: 'Паспорт РФ', type: 'PASSPORT', priority: 15,
      mask: 'DIGITS_ONLY', maskLabel: 'DIGITS_ONLY', config: { char: '*' },
      pattern: new RegExp(B_START + '\\d{4}\\s?\\d{6}' + B_END, 'gu'),
      validators: ['passport_rf'],
      hint: 'Серия и номер: заменяем все цифры, пробел сохраняем.'
    },
    {
      id: 4, name: 'snils', label: 'СНИЛС', type: 'SNILS', priority: 15,
      mask: 'KEEP_LAST_N', maskLabel: 'KEEP_LAST_N · 2', config: { n: 2 },
      pattern: new RegExp(B_START + '\\d{3}-\\d{3}-\\d{3}\\s?\\d{2}' + B_END, 'gu'),
      validators: ['snils'],
      hint: 'Страховой номер: контрольная сумма, открыты последние две цифры.'
    },
    {
      id: 5, name: 'inn12', label: 'ИНН · 12', type: 'INN', priority: 12,
      mask: 'KEEP_LAST_N', maskLabel: 'KEEP_LAST_N · 4', config: { n: 4 },
      pattern: new RegExp(B_START + '\\d{12}' + B_END, 'gu'),
      validators: ['inn12'],
      hint: 'ИНН физлица: две контрольные цифры, открыты последние четыре.'
    },
    {
      id: 6, name: 'inn10', label: 'ИНН · 10', type: 'INN', priority: 12,
      mask: 'KEEP_LAST_N', maskLabel: 'KEEP_LAST_N · 4', config: { n: 4 },
      pattern: new RegExp(B_START + '\\d{10}' + B_END, 'gu'),
      validators: ['inn10'],
      hint: 'ИНН организации: одна контрольная цифра, открыты последние четыре.'
    },
    {
      id: 7, name: 'credit_card', label: 'Карта', type: 'CREDIT_CARD', priority: 5,
      mask: 'CREDIT_CARD', maskLabel: 'CREDIT_CARD · 4', config: { keep_last: 4 },
      pattern: new RegExp(B_START + '(?:\\d[ -]?){13,19}' + B_END, 'gu'),
      validators: ['luhn'],
      hint: 'Номер карты: алгоритм Луна, открыты последние четыре цифры.'
    },
    {
      id: 8, name: 'person_name_ru', label: 'ФИО', type: 'NAME', priority: 30,
      mask: 'FAKE_NAME', maskLabel: 'FAKE_NAME',
      pattern: new RegExp(B_START + '[А-ЯЁ][а-яё]+\\s+[А-ЯЁ][а-яё]+' + B_END, 'gu'),
      contextRequired: ['фио', 'гражданин', 'подписал', 'зовут', 'клиент'],
      contextWindow: 40,
      hint: 'Два слова с заглавной буквы рядом с контекстным словом: подставляем псевдоним.'
    }
  ];

  /* ---------- Валидаторы (src/core/validators.py) ---------- */

  const digitsOf = (text) => (text.match(/\p{Nd}/gu) || []).join('');

  const VALIDATORS = {
    luhn(text) {
      const d = digitsOf(text);
      if (!d) return false;
      let total = 0;
      for (let i = 0; i < d.length; i++) {
        let n = Number(d[d.length - 1 - i]);
        if (i % 2 === 1) {
          n *= 2;
          if (n > 9) n -= 9;
        }
        total += n;
      }
      return total % 10 === 0;
    },

    snils(text) {
      const d = digitsOf(text);
      if (d.length !== 11) return false;
      let s = 0;
      for (let i = 0; i < 9; i++) s += Number(d[i]) * (9 - i);
      let check;
      if (s < 100) check = s;
      else if (s === 100 || s === 101) check = 0;
      else {
        check = s % 101;
        if (check === 100) check = 0;
      }
      return check === Number(d.slice(9, 11));
    },

    inn10(text) {
      const d = digitsOf(text);
      if (d.length !== 10) return false;
      const w = [2, 4, 10, 3, 5, 9, 4, 6, 8];
      let s = 0;
      for (let i = 0; i < 9; i++) s += Number(d[i]) * w[i];
      return (s % 11) % 10 === Number(d[9]);
    },

    inn12(text) {
      const d = digitsOf(text);
      if (d.length !== 12) return false;
      const w11 = [7, 2, 4, 10, 3, 5, 9, 4, 6, 8];
      const w12 = [3, 7, 2, 4, 10, 3, 5, 9, 4, 6, 8];
      let s11 = 0;
      let s12 = 0;
      for (let i = 0; i < 10; i++) s11 += Number(d[i]) * w11[i];
      for (let i = 0; i < 11; i++) s12 += Number(d[i]) * w12[i];
      return (s11 % 11) % 10 === Number(d[10]) && (s12 % 11) % 10 === Number(d[11]);
    },

    passport_rf(text) {
      return digitsOf(text).length === 10;
    },

    phone_ru(text) {
      const d = digitsOf(text);
      if (d.length === 11 && '78'.includes(d[0])) return true;
      if (d.length === 10 && d[0] === '9') return true;
      return false;
    }
  };

  function runValidators(text, rule) {
    const names = rule.validators || [];
    if (!names.length) return { pass: true, confidence: 1, failed: [] };
    const failed = [];
    let passed = 0;
    let total = 0;
    for (const name of names) {
      const fn = VALIDATORS[name];
      if (!fn) continue;
      total += 1;
      let ok = false;
      try {
        ok = fn(text, rule.config || {});
      } catch (e) {
        ok = false;
      }
      if (ok) passed += 1;
      else failed.push(name);
    }
    if (total === 0) return { pass: true, confidence: 1, failed: [] };
    const confidence = rule.validatorMode === 'any' ? passed / total : (passed === total ? 1 : 0);
    return { pass: confidence > 0, confidence, failed };
  }

  /* ---------- Контекст (src/core/context.py) ---------- */

  function hasContext(text, start, end, window, required, forbidden) {
    const before = text.slice(Math.max(0, start - window), start);
    const after = text.slice(end, end + window);
    const ctx = (before + ' ' + after).toLowerCase();

    if (required && required.length) {
      if (!required.some((key) => ctx.includes(String(key).toLowerCase()))) return false;
    }
    if (forbidden && forbidden.length) {
      if (forbidden.some((key) => ctx.includes(String(key).toLowerCase()))) return false;
    }
    return true;
  }

  /* ---------- Маскирование (src/core/masking.py) ---------- */

  const FAKE_FIRST_NAMES = ['Александр', 'Дмитрий', 'Максим', 'Сергей', 'Андрей', 'Алексей', 'Иван', 'Анна', 'Мария', 'Екатерина', 'Ольга'];
  const FAKE_LAST_NAMES = ['Смирнов', 'Иванов', 'Кузнецов', 'Соколов', 'Попов', 'Лебедев', 'Козлов', 'Новиков', 'Морозов', 'Петров'];
  const FAKE_DOMAINS = ['example.com', 'example.org', 'test.local', 'sample.io'];

  function pick(items, seed) {
    const hex = sha256(seed);
    return items[Number(BigInt('0x' + hex) % BigInt(items.length))];
  }

  const MASKERS = {
    EMAIL(text) {
      const at = text.indexOf('@');
      if (at < 0) return '*'.repeat(text.length);
      const local = text.slice(0, at);
      const domain = text.slice(at + 1);
      if (local.length <= 1) return '*@' + domain;
      return local[0] + '*'.repeat(local.length - 1) + '@' + domain;
    },

    PHONE(text, cfg) {
      const keepPrefix = Number(cfg.keep_prefix ?? 4);
      const keepSuffix = Number(cfg.keep_suffix ?? 2);
      const digits = (text.match(/\p{Nd}/gu) || []);
      const n = digits.length;
      if (n <= keepPrefix + keepSuffix) return n ? '*'.repeat(n) : text;
      const masked = digits.slice(0, keepPrefix)
        .concat(new Array(n - keepPrefix - keepSuffix).fill('*'))
        .concat(digits.slice(-keepSuffix));
      let i = 0;
      let out = '';
      for (const ch of text) {
        if (/\p{Nd}/u.test(ch)) out += masked[i++];
        else out += ch;
      }
      return out;
    },

    INITIALS(text) {
      const parts = text.split(/\s+/).filter(Boolean);
      if (!parts.length) return text;
      if (parts.length === 1) return parts[0][0] + '.';
      return parts[0][0] + '. ' + parts[1][0] + '.';
    },

    FULL(text, cfg) {
      return String(cfg.char ?? '*').repeat(text.length);
    },

    KEEP_LAST_N(text, cfg) {
      const n = Number(cfg.n ?? 2);
      if (text.length <= n) return '*'.repeat(text.length);
      return '*'.repeat(text.length - n) + text.slice(-n);
    },

    HASH(text, cfg) {
      return sha256(String(cfg.salt ?? '') + text).slice(0, 16);
    },

    DIGITS_ONLY(text, cfg) {
      const char = String(cfg.char ?? '9');
      const random = Boolean(cfg.random);
      let out = '';
      for (const ch of text) {
        if (/\p{Nd}/u.test(ch)) out += random ? String(Math.floor(Math.random() * 10)) : char;
        else out += ch;
      }
      return out;
    },

    CREDIT_CARD(text, cfg) {
      const keep = Number(cfg.keep_last ?? 4);
      const digits = text.match(/\p{Nd}/gu) || [];
      if (digits.length < keep) return '*'.repeat(text.length);
      const masked = new Array(digits.length - keep).fill('*').concat(digits.slice(-keep));
      let i = 0;
      let out = '';
      for (const ch of text) {
        if (/\p{Nd}/u.test(ch)) out += masked[i++];
        else out += ch;
      }
      return out;
    },

    FAKE_NAME(text, cfg) {
      const seed = String(cfg.salt ?? '') + text;
      return pick(FAKE_FIRST_NAMES, seed + ':f') + ' ' + pick(FAKE_LAST_NAMES, seed + ':l');
    },

    FAKE_EMAIL(text, cfg) {
      const seed = String(cfg.salt ?? '') + text;
      const hash = sha256(seed).slice(0, 8);
      return 'user_' + hash + '@' + pick(FAKE_DOMAINS, seed + ':d');
    },

    HMAC_TOKEN(text, cfg) {
      const prefix = String(cfg.prefix ?? 'TKN');
      const length = Number(cfg.length ?? 16);
      return prefix + '_' + sha256(String(cfg.secret ?? 'default-secret-change-me') + '|' + text).slice(0, length);
    }
  };

  function maskOriginal(strategy, text, cfg) {
    const fn = MASKERS[strategy];
    if (!fn) return text;
    try {
      return fn(text, cfg || {});
    } catch (e) {
      return text;
    }
  }

  /* ---------- Конвейер ---------- */

  function cloneRegex(re) {
    return new RegExp(re.source, re.flags);
  }

  function analyze(text, enabledNames, options) {
    const opts = options || {};
    const enabled = enabledNames instanceof Set ? enabledNames : new Set(enabledNames || RULES.map((r) => r.name));
    const active = RULES
      .filter((r) => enabled.has(r.name))
      .sort((a, b) => a.priority - b.priority);

    const accepted = [];
    const trace = [];

    for (const rule of active) {
      const rx = cloneRegex(rule.pattern);
      let match;
      while ((match = rx.exec(text)) !== null) {
        const original = match[0];
        if (!original.length) {
          rx.lastIndex += 1;
          continue;
        }
        const start = match.index;
        const end = start + original.length;

        const check = runValidators(original, rule);
        if (!check.pass) {
          trace.push({
            ruleName: rule.name, type: rule.type, status: 'validator',
            original, start, end,
            reason: 'не прошёл валидатор ' + check.failed.join(', ')
          });
          continue;
        }

        if (!hasContext(text, start, end, rule.contextWindow ?? 50, rule.contextRequired || null, rule.contextForbidden || null)) {
          trace.push({
            ruleName: rule.name, type: rule.type, status: 'context',
            original, start, end,
            reason: 'нет контекстного слова: ' + (rule.contextRequired || []).join(', ')
          });
          continue;
        }

        const overlap = accepted.find((a) => !(end <= a.start || start >= a.end));
        if (overlap) {
          trace.push({
            ruleName: rule.name, type: rule.type, status: 'overlap',
            original, start, end,
            reason: 'перекрыто правилом ' + overlap.ruleName
          });
          continue;
        }

        accepted.push({
          ruleId: rule.id, ruleName: rule.name, type: rule.type,
          start, end, original,
          masked: maskOriginal(rule.mask, original, rule.config),
          confidence: check.confidence
        });
      }
    }

    accepted.sort((a, b) => a.start - b.start);

    let out = '';
    let cursor = 0;
    for (const d of accepted) {
      out += text.slice(cursor, d.start);
      out += d.masked;
      cursor = d.end;
    }
    out += text.slice(cursor);

    return {
      originalText: text,
      anonymizedText: out,
      detections: accepted,
      rulesApplied: active.length,
      trace,
      source: opts.source || 'js'
    };
  }

  global.PII = {
    RULES,
    VALIDATORS,
    MASKERS,
    analyze,
    maskOriginal,
    hasContext,
    sha256
  };
})(window);
