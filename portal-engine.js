/**
 * PDs' Event Invitation and Registration Portal — Browser Backend Engine (GitHub Pages)
 *
 * Self-contained browser-native implementation of the portal backend API (google.script.run)
 * using localStorage persistence, pure-JS SHA-256 / HMAC-SHA256, native PDF generation,
 * CSV exports, and cross-device Event QR metadata hydration (?event=EVT-xxx&e=...).
 */
(function () {
  'use strict';

  const STORAGE_KEY = 'pds_event_portal_ghpages_v1';
  const API_URL_STORAGE_KEY = 'pds_portal_gas_api_url_v1';
  // Live Google Apps Script Web App API (/exec) URL connecting all visitors & phones directly to the 3 Google Sheets:
  const DEFAULT_GOOGLE_API_URL = 'https://script.google.com/macros/s/AKfycbwe4vINrmAQID34u5HNPh-rX9JORqkZmSuFCvK_N-yFJIV7wQjuXtJdhWqzCMWd_murMQ/exec';

  function normalizeGasApiUrl(raw) {
    const s = String(raw || '').trim();
    if (!/^https:\/\/script\.google\.com\/macros\/s\/[A-Za-z0-9_-]+\/exec(\?.*)?$/i.test(s)) return '';
    return s.split('?')[0];
  }

  function getLiveApiUrl() {
    try {
      if (typeof localStorage !== 'undefined') {
        const stored = normalizeGasApiUrl(localStorage.getItem(API_URL_STORAGE_KEY));
        if (stored) return stored;
      }
    } catch (_) {}
    return normalizeGasApiUrl(DEFAULT_GOOGLE_API_URL);
  }

  const CONFIG = {
    EVENT_NAME: 'Annual Community Event 2026',
    EVENT_SUBTITLE: 'Official Event Portal — Register or Manage Check-In',
    ORGANIZER_NAME: 'Event Organizing Committee',
    EVENT_DATE: '2026-12-15',
    EVENT_TIME: '10:00 AM – 4:00 PM',
    EVENT_PLACE: 'Main Auditorium, City Convention Center',
    ORGANIZER_PIN: '2026',
    ADMIN_PIN: '9999'
  };

  const DEFAULT_FORM_FIELDS = [
    { id: 'name', label: 'Name', type: 'text', required: true, placeholder: 'Enter your full name', options: [] },
    { id: 'age', label: 'Age', type: 'number', required: true, placeholder: 'e.g., 25', options: [] },
    { id: 'sex', label: 'Gender', type: 'radio', required: true, placeholder: '', options: ['Male', 'Female'] },
    { id: 'address', label: 'Address', type: 'textarea', required: true, placeholder: 'House/Street, City, State, PIN/ZIP code', options: [] },
    { id: 'mobile', label: 'Mobile Number', type: 'tel', required: true, placeholder: 'e.g., +91 98765 43210', options: [] },
    { id: 'profession', label: 'Profession', type: 'radio', required: true, placeholder: '', options: ['Student', 'Business', 'Professional'] }
  ];

  const ALLOWED_FIELD_TYPES = ['text', 'number', 'email', 'tel', 'textarea', 'radio', 'select', 'date'];

  /* ============================================================
   * Pure-JS Synchronous SHA-256, HMAC-SHA256 & Encoding Helpers
   * ============================================================ */
  const SHA256_K = new Uint32Array([
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
  ]);

  function utf8Bytes(str) {
    return new TextEncoder().encode(String(str == null ? '' : str));
  }

  function sha256Bytes(bytes) {
    const bitLen = bytes.length * 8;
    const padLen = ((bytes.length + 9 + 63) & ~63);
    const buf = new Uint8Array(padLen);
    buf.set(bytes);
    buf[bytes.length] = 0x80;
    const dv = new DataView(buf.buffer);
    dv.setUint32(padLen - 8, Math.floor(bitLen / 0x100000000), false);
    dv.setUint32(padLen - 4, bitLen >>> 0, false);

    let h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a;
    let h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
    const w = new Uint32Array(64);

    for (let off = 0; off < padLen; off += 64) {
      for (let i = 0; i < 16; i++) w[i] = dv.getUint32(off + i * 4, false);
      for (let i = 16; i < 64; i++) {
        const s0 = ((w[i - 15] >>> 7) | (w[i - 15] << 25)) ^ ((w[i - 15] >>> 18) | (w[i - 15] << 14)) ^ (w[i - 15] >>> 3);
        const s1 = ((w[i - 2] >>> 17) | (w[i - 2] << 15)) ^ ((w[i - 2] >>> 19) | (w[i - 2] << 13)) ^ (w[i - 2] >>> 10);
        w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
      }
      let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
      for (let i = 0; i < 64; i++) {
        const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
        const ch = (e & f) ^ (~e & g);
        const t1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
        const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
        const maj = (a & b) ^ (a & c) ^ (b & c);
        const t2 = (S0 + maj) >>> 0;
        h = g; g = f; f = e; e = (d + t1) >>> 0;
        d = c; c = b; b = a; a = (t1 + t2) >>> 0;
      }
      h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0;
      h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0; h6 = (h6 + g) >>> 0; h7 = (h7 + h) >>> 0;
    }
    const out = new Uint8Array(32);
    const odv = new DataView(out.buffer);
    [h0, h1, h2, h3, h4, h5, h6, h7].forEach((val, idx) => odv.setUint32(idx * 4, val, false));
    return out;
  }

  function bytesToHex(bytes) {
    let hex = '';
    for (let i = 0; i < bytes.length; i++) hex += bytes[i].toString(16).padStart(2, '0');
    return hex;
  }

  function sha256Hex(str) {
    return bytesToHex(sha256Bytes(utf8Bytes(str)));
  }

  function hmacSha256Hex(keyStr, msgStr) {
    let key = utf8Bytes(keyStr);
    if (key.length > 64) key = sha256Bytes(key);
    const kPad = new Uint8Array(64);
    kPad.set(key);
    const oPad = new Uint8Array(64);
    const iPad = new Uint8Array(64);
    for (let i = 0; i < 64; i++) {
      oPad[i] = kPad[i] ^ 0x5c;
      iPad[i] = kPad[i] ^ 0x36;
    }
    const msg = utf8Bytes(msgStr);
    const inner = new Uint8Array(64 + msg.length);
    inner.set(iPad, 0);
    inner.set(msg, 64);
    const innerHash = sha256Bytes(inner);
    const outer = new Uint8Array(64 + 32);
    outer.set(oPad, 0);
    outer.set(innerHash, 64);
    return bytesToHex(sha256Bytes(outer));
  }

  function randomHex(byteCount) {
    const arr = new Uint8Array(byteCount);
    if (typeof crypto !== 'undefined' && crypto.getRandomValues) {
      crypto.getRandomValues(arr);
    } else {
      for (let i = 0; i < byteCount; i++) arr[i] = Math.floor(Math.random() * 256);
    }
    return bytesToHex(arr);
  }

  function randomInt(max) {
    if (typeof crypto !== 'undefined' && crypto.getRandomValues) {
      const a = new Uint32Array(1);
      crypto.getRandomValues(a);
      return a[0] % max;
    }
    return Math.floor(Math.random() * max);
  }

  function bytesToBase64(bytes) {
    let bin = '';
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin);
  }

  function toBase64(str) {
    return bytesToBase64(utf8Bytes(str));
  }

  function toBase64Url(str) {
    return toBase64(str).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }

  function fromBase64Url(b64u) {
    let s = String(b64u || '').replace(/-/g, '+').replace(/_/g, '/');
    while (s.length % 4) s += '=';
    const bin = atob(s);
    const arr = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) arr[i] = bin.charCodeAt(i);
    return new TextDecoder().decode(arr);
  }

  const SESSION_SECRET = sha256Hex('pds-portal-ghpages-session-secret-v1');

  function cloneDefaultFields() {
    return DEFAULT_FORM_FIELDS.map((f) => ({ ...f, options: [...f.options] }));
  }

  function nowFormatted() {
    const d = new Date();
    const pad = (n) => String(n).padStart(2, '0');
    return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
  }

  function getTodayIso() {
    const d = new Date();
    const pad = (n) => String(n).padStart(2, '0');
    return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
  }

  function isEventElapsed(eventDate) {
    const clean = String(eventDate || '').trim();
    return /^\d{4}-\d{2}-\d{2}$/.test(clean) && getTodayIso() > clean;
  }

  function sanitizeOptionalIsoDate(raw, fieldLabel) {
    const s = String(raw == null ? '' : raw).trim();
    if (!s) return '';
    if (!/^\d{4}-\d{2}-\d{2}$/.test(s)) throw new Error(`${fieldLabel || 'Date'} must be in YYYY-MM-DD format.`);
    return s;
  }

  function validateRegistrationWindow(regStartDate, regEndDate, eventDate) {
    const s = String(regStartDate || '').trim();
    const e = String(regEndDate || '').trim();
    const ev = String(eventDate || '').trim();
    if (s && e && e < s) throw new Error('Registration End Date cannot be earlier than Registration Start Date.');
    if (s && /^\d{4}-\d{2}-\d{2}$/.test(ev) && s > ev) throw new Error('Registration Start Date cannot be after the Date of Event.');
    if (e && /^\d{4}-\d{2}-\d{2}$/.test(ev) && e > ev) throw new Error('Registration End Date cannot be after the Date of Event.');
  }

  function assertRegistrationWindowOpen(settings) {
    if (isEventElapsed(settings.eventDate)) throw new Error('Registration is closed because the Date of Event has elapsed.');
    const today = getTodayIso();
    const s = String(settings.regStartDate || '').trim();
    const e = String(settings.regEndDate || '').trim();
    if (/^\d{4}-\d{2}-\d{2}$/.test(s) && today < s) {
      throw new Error(`Registration for this event has not started yet. Registration opens on ${s}.`);
    }
    if (/^\d{4}-\d{2}-\d{2}$/.test(e) && today > e) {
      throw new Error(`Registration for this event closed on ${e}.`);
    }
  }

  function hashPassword(password, salt) {
    return sha256Hex(`${salt}:${password}`);
  }

  function issueUserSessionToken(userId, email) {
    const payload = JSON.stringify({ uid: userId, email, exp: Date.now() + 24 * 60 * 60 * 1000 });
    const encoded = toBase64Url(payload);
    const sig = hmacSha256Hex(SESSION_SECRET, encoded);
    return `${encoded}.${sig}`;
  }

  function getBaseUrl() {
    try {
      const url = new URL(window.location.href);
      return url.origin + url.pathname;
    } catch (_) {
      return '';
    }
  }

  /* ============================================================
   * Cross-Device Public Event Snapshot Encoding (for Event QR)
   * ============================================================ */
  function encodePublicEventMeta(rec) {
    if (!rec) return '';
    try {
      const compact = [
        String(rec.eventName || '').slice(0, 48),
        String(rec.eventSubtitle || '').slice(0, 48),
        String(rec.organizerName || '').slice(0, 36),
        String(rec.eventDate || '').slice(0, 10),
        String(rec.eventTime || '').slice(0, 24),
        String(rec.eventPlace || '').slice(0, 42)
      ];
      return toBase64Url(JSON.stringify(compact));
    } catch (_) {
      return '';
    }
  }

  function hydrateEventFromUrlParam(db, eventId, encodedMeta) {
    if (!eventId || !encodedMeta) return;
    if (getEventRecordById(db, eventId)) return;
    try {
      const parsed = JSON.parse(fromBase64Url(encodedMeta));
      if (!Array.isArray(parsed) || !parsed[0]) return;
      const now = nowFormatted();
      const eventDate = String(parsed[3] || '').trim();
      db.organizers.push({
        organizerId: `ORG-QR-${eventId}`,
        eventId: String(eventId).trim(),
        ownerUserId: '',
        organizerName: String(parsed[2] || 'Event Organizer').trim(),
        organizerEmail: '',
        organizerMobile: '',
        organizerPin: CONFIG.ORGANIZER_PIN,
        eventName: String(parsed[0] || 'Event').trim(),
        eventSubtitle: String(parsed[1] || '').trim(),
        eventDate,
        eventTime: String(parsed[4] || '').trim(),
        eventPlace: String(parsed[5] || '').trim(),
        status: isEventElapsed(eventDate) ? 'Concluded' : 'Active',
        lastUpdated: now,
        fields: cloneDefaultFields(),
        participantLink: ''
      });
      saveDb(db);
    } catch (_) {}
  }

  /* ============================================================
   * LocalStorage Database
   * ============================================================ */
  function ensureDb() {
    try {
      if (typeof localStorage !== 'undefined') {
        const raw = localStorage.getItem(STORAGE_KEY);
        if (raw) {
          const parsed = JSON.parse(raw);
          if (parsed && Array.isArray(parsed.users) && Array.isArray(parsed.organizers)) {
            return parsed;
          }
        }
      }
    } catch (_) {}

    const seedSalt = randomHex(16);
    const seedNow = nowFormatted();
    const db = {
      users: [
        {
          userId: 'USR-001',
          fullName: 'Event Organizing Committee',
          email: 'user@example.com',
          mobile: '+91 98765 00001',
          passwordSalt: seedSalt,
          passwordHash: hashPassword('Event@2026', seedSalt),
          status: 'Active',
          loginCount: 1,
          createdAt: seedNow,
          lastLogin: seedNow,
          lastPasswordReset: ''
        }
      ],
      loginLogs: [
        {
          timestamp: seedNow,
          action: 'Sign Up',
          userId: 'USR-001',
          fullName: 'Event Organizing Committee',
          email: 'user@example.com',
          mobile: '+91 98765 00001',
          result: 'Success',
          details: 'Initial demo user account seeded'
        }
      ],
      organizers: [
        {
          organizerId: 'ORG-001',
          eventId: 'EVT-001',
          ownerUserId: 'USR-001',
          organizerName: CONFIG.ORGANIZER_NAME,
          organizerEmail: 'user@example.com',
          organizerMobile: '+91 98765 00001',
          organizerPin: '2026',
          eventName: CONFIG.EVENT_NAME,
          eventSubtitle: CONFIG.EVENT_SUBTITLE,
          eventDate: CONFIG.EVENT_DATE,
          eventTime: CONFIG.EVENT_TIME,
          eventPlace: CONFIG.EVENT_PLACE,
          status: 'Active',
          lastUpdated: seedNow,
          fields: cloneDefaultFields(),
          participantLink: ''
        },
        {
          organizerId: 'ORG-002',
          eventId: 'EVT-002',
          ownerUserId: 'USR-001',
          organizerName: CONFIG.ORGANIZER_NAME,
          organizerEmail: 'user@example.com',
          organizerMobile: '+91 98765 00001',
          organizerPin: '2025',
          eventName: 'Spring Tech Workshop 2025',
          eventSubtitle: 'Concluded Event Archive — PDF Summary Only',
          eventDate: '2025-03-20',
          eventTime: '9:30 AM – 3:00 PM',
          eventPlace: 'Seminar Hall B, Innovation Hub',
          status: 'Concluded',
          lastUpdated: '2025-03-20 15:30',
          fields: cloneDefaultFields(),
          participantLink: ''
        }
      ],
      participants: [
        {
          serialNumber: 1,
          timestamp: seedNow,
          eventId: 'EVT-001',
          ackNo: 'ACK-2026-0001-DEMO',
          values: {
            name: 'Priya Sharma',
            age: 26,
            sex: 'Female',
            address: '14 FC Road, Pune, Maharashtra 411004',
            mobile: '+91 98765 43210',
            profession: 'Professional'
          },
          qrPayload: 'EVENT: Annual Community Event 2026\nSR NO: #1\nACK: ACK-2026-0001-DEMO\nNAME: Priya Sharma\nMOBILE: +91 98765 43210',
          status: 'Registered',
          checkInTime: ''
        },
        {
          serialNumber: 2,
          timestamp: seedNow,
          eventId: 'EVT-001',
          ackNo: 'ACK-2026-0002-K8M4',
          values: {
            name: 'Aarav Patel',
            age: 21,
            sex: 'Male',
            address: '22 MG Road, Bengaluru, Karnataka',
            mobile: '+91 98220 11223',
            profession: 'Student'
          },
          qrPayload: 'EVENT: Annual Community Event 2026\nSR NO: #2\nACK: ACK-2026-0002-K8M4\nNAME: Aarav Patel\nMOBILE: +91 98220 11223',
          status: 'Checked In',
          checkInTime: '2026-11-28 10:15'
        },
        {
          serialNumber: 1,
          timestamp: '2025-03-18 11:05',
          eventId: 'EVT-002',
          ackNo: 'ACK-2025-0001-PAST',
          values: {
            name: 'Meera Deshmukh',
            age: 31,
            sex: 'Female',
            address: '9 Shivajinagar, Pune',
            mobile: '+91 98111 22334',
            profession: 'Business'
          },
          qrPayload: 'EVENT: Spring Tech Workshop 2025\nSR NO: #1\nACK: ACK-2025-0001-PAST\nNAME: Meera Deshmukh',
          status: 'Checked In',
          checkInTime: '2025-03-20 09:42'
        }
      ]
    };
    saveDb(db);
    return db;
  }

  function saveDb(db) {
    try {
      if (typeof localStorage !== 'undefined') {
        localStorage.setItem(STORAGE_KEY, JSON.stringify(db));
      }
    } catch (_) {}
  }

  function appendLoginLog(db, action, userId, fullName, email, mobile, result, details) {
    db.loginLogs.unshift({
      timestamp: nowFormatted(),
      action: String(action || ''),
      userId: String(userId || '—'),
      fullName: String(fullName || '—'),
      email: String(email || ''),
      mobile: String(mobile || '—'),
      result: String(result || ''),
      details: String(details || '')
    });
    if (db.loginLogs.length > 200) db.loginLogs.length = 200;
  }

  function assertAdminPin(adminPin) {
    if (String(adminPin || '').trim() !== CONFIG.ADMIN_PIN) {
      throw new Error('Incorrect Portal Admin PIN. Access denied.');
    }
  }

  function assertUserSession(db, token) {
    const parts = String(token || '').trim().split('.');
    if (parts.length !== 2) throw new Error('Your session has expired. Please Sign In again.');
    const expected = hmacSha256Hex(SESSION_SECRET, parts[0]);
    if (parts[1] !== expected) throw new Error('Invalid user session. Please Sign In again.');
    let parsed;
    try {
      parsed = JSON.parse(fromBase64Url(parts[0]));
    } catch (_) {
      throw new Error('Invalid user session. Please Sign In again.');
    }
    if (!parsed || !parsed.uid || Date.now() > Number(parsed.exp || 0)) {
      throw new Error('Your session has expired. Please Sign In again.');
    }
    const u = db.users.find((x) => x.userId === parsed.uid);
    if (!u) throw new Error('User account not found. Please Sign In again.');
    if (u.status === 'Disabled') throw new Error('This user account is disabled.');
    return { userId: u.userId, fullName: u.fullName, email: u.email, mobile: u.mobile };
  }

  function getEventRecordById(db, eventId) {
    const t = String(eventId || '').trim().toLowerCase();
    if (!t) return null;
    return db.organizers.find((o) => o.eventId.toLowerCase() === t || o.organizerId.toLowerCase() === t) || null;
  }

  function getActiveOrganizerRecord(db) {
    return db.organizers.find((o) => o.status === 'Active') || db.organizers[0] || null;
  }

  function assertUserOwnsEvent(db, user, eventId) {
    const rec = getEventRecordById(db, eventId);
    if (!rec) throw new Error('Event record not found.');
    const owns = (rec.ownerUserId && rec.ownerUserId === user.userId)
      || (!rec.ownerUserId && String(rec.organizerEmail || '').toLowerCase() === user.email.toLowerCase());
    if (!owns) throw new Error('Access denied: this event belongs to another user account.');
    return rec;
  }

  function assertOrganizerPin(db, pin, identifier, eventId) {
    const cleanPin = String(pin || '').trim();
    const cleanId = String(identifier || '').trim().toLowerCase();
    const cleanEv = String(eventId || '').trim().toLowerCase();
    if (!cleanPin) throw new Error('Please enter the Organizer PIN.');

    if (cleanEv) {
      const target = getEventRecordById(db, cleanEv);
      if (!target) throw new Error('Event not found.');
      if (String(target.organizerPin) !== cleanPin) {
        throw new Error(`Incorrect Organizer PIN for ${target.eventId}. Please enter the PIN for this event only.`);
      }
      if (cleanId && target.organizerEmail.toLowerCase() !== cleanId && target.organizerId.toLowerCase() !== cleanId && target.eventId.toLowerCase() !== cleanId) {
        throw new Error(`Organizer Email / ID does not match ${target.eventId}.`);
      }
      return target;
    }

    const matched = db.organizers.find((o) => {
      if (String(o.organizerPin) !== cleanPin) return false;
      if (!cleanId) return true;
      return o.organizerEmail.toLowerCase() === cleanId
        || o.organizerId.toLowerCase() === cleanId
        || o.eventId.toLowerCase() === cleanId;
    });
    if (!matched) throw new Error('Incorrect Organizer PIN or Email/ID. Access denied.');
    return matched;
  }

  const ALLOWED_EVENT_THEMES = ['navy', 'emerald', 'burgundy', 'teal', 'amber'];
  const ALLOWED_PASS_ANIMS = ['classic', 'p1', 'p2', 'p3', 'p4', 'p5', 'p6'];

  function sanitizeEventTheme(rawTheme) {
    const clean = String(rawTheme || '').trim().toLowerCase();
    return ALLOWED_EVENT_THEMES.includes(clean) ? clean : 'navy';
  }

  function sanitizeEventPassAnim(rawAnim) {
    const clean = String(rawAnim || '').trim().toLowerCase();
    return ALLOWED_PASS_ANIMS.includes(clean) ? clean : 'classic';
  }

  function sanitizeEventSponsors(rawSponsors) {
    let list = rawSponsors;
    if (typeof list === 'string') {
      try { list = JSON.parse(list); } catch (_) { list = []; }
    }
    if (!Array.isArray(list)) return [];
    const out = [];
    for (let i = 0; i < list.length && out.length < 8; i++) {
      const item = list[i];
      if (!item || typeof item !== 'object') continue;
      const name = String(item.name || '').trim().slice(0, 80);
      const role = String(item.role || '').trim().slice(0, 48);
      let logo = String(item.logo || '').trim();
      if (logo && logo.length > 6500 && !/^https:\/\/[^\s"'<>]+$/i.test(logo)) {
        throw new Error(`Sponsor #${i + 1} logo is too large. Please re-upload a smaller image.`);
      }
      if (!name && !logo) continue;
      out.push({ name, role, logo });
    }
    if (JSON.stringify(out).length > 46500) {
      throw new Error('Combined sponsor logos exceed storage capacity. Please use fewer or simpler sponsor logos.');
    }
    return out;
  }

  function recToSettings(rec) {
    if (!rec) {
      return {
        eventName: CONFIG.EVENT_NAME,
        eventSubtitle: CONFIG.EVENT_SUBTITLE,
        organizerName: CONFIG.ORGANIZER_NAME,
        eventDate: CONFIG.EVENT_DATE,
        eventTime: CONFIG.EVENT_TIME,
        eventPlace: CONFIG.EVENT_PLACE,
        eventLogo: '',
        eventTheme: 'navy',
        eventPassBg: '',
        regStartDate: '',
        regEndDate: '',
        eventPassAnim: 'classic',
        enableCertificate: true,
        certBg: '',
        certConfig: null,
        sponsors: [],
        certSignImg: ''
      };
    }
    return {
      eventName: rec.eventName || CONFIG.EVENT_NAME,
      eventSubtitle: rec.eventSubtitle || '',
      organizerName: rec.organizerName || CONFIG.ORGANIZER_NAME,
      eventDate: rec.eventDate || '',
      eventTime: rec.eventTime || '',
      eventPlace: rec.eventPlace || '',
      eventLogo: rec.eventLogo || '',
      eventTheme: sanitizeEventTheme(rec.eventTheme),
      eventPassBg: rec.eventPassBg || '',
      regStartDate: rec.regStartDate || '',
      regEndDate: rec.regEndDate || '',
      eventPassAnim: sanitizeEventPassAnim(rec.eventPassAnim),
      enableCertificate: rec.enableCertificate !== false && String(rec.enableCertificate).toLowerCase() !== 'false' && String(rec.enableCertificate).toLowerCase() !== 'no',
      certBg: rec.certBg || '',
      certConfig: (rec.certConfig && typeof rec.certConfig === 'object') ? Object.assign({}, rec.certConfig) : null,
      sponsors: sanitizeEventSponsors(rec.sponsors),
      certSignImg: String(rec.certSignImg || '').trim()
    };
  }

  function getFieldsForEvent(rec) {
    const raw = (rec && Array.isArray(rec.fields) && rec.fields.length) ? rec.fields : cloneDefaultFields();
    return raw.map((f) => (
      f && String(f.label || '').trim().toLowerCase() === 'sex'
        ? Object.assign({}, f, { label: 'Gender' })
        : f
    ));
  }

  function buildShareUrl(baseUrl, eventId, rec) {
    const sep = baseUrl.indexOf('?') === -1 ? '?' : '&';
    const base = `${baseUrl}${sep}event=${encodeURIComponent(eventId)}`;
    if (!rec) return base;
    const meta = encodePublicEventMeta(rec);
    if (meta && (base.length + meta.length + 3) <= 270) {
      return `${base}&e=${meta}`;
    }
    return base;
  }

  function buildCheckInUrl(baseUrl, eventId) {
    const sep = baseUrl.indexOf('?') === -1 ? '?' : '&';
    return `${baseUrl}${sep}event=${encodeURIComponent(eventId)}&mode=checkin`;
  }

  function buildUserWorkspaceResponse(db, user, token, baseUrl) {
    const events = db.organizers
      .filter((o) => (o.ownerUserId && o.ownerUserId === user.userId)
        || (!o.ownerUserId && String(o.organizerEmail || '').toLowerCase() === user.email.toLowerCase()))
      .map((o) => {
        const evRows = db.participants.filter((p) => p.eventId === o.eventId);
        const checkedIn = evRows.filter((p) => p.status === 'Checked In').length;
        const shareUrl = o.participantLink
          ? o.participantLink.replace(/([?&])(mode|role)=participant(&|$)/i, (_, p1, p2, p3) => (p3 ? p1 : '')).replace(/[?&]$/, '')
          : buildShareUrl(baseUrl, o.eventId, o);
        return {
          organizerId: o.organizerId,
          eventId: o.eventId,
          eventName: o.eventName,
          eventSubtitle: o.eventSubtitle,
          organizerName: o.organizerName,
          eventDate: o.eventDate,
          eventTime: o.eventTime,
          eventPlace: o.eventPlace,
          eventLogo: o.eventLogo || '',
          eventTheme: sanitizeEventTheme(o.eventTheme),
          eventPassBg: o.eventPassBg || '',
          hasCustomPassBg: Boolean(o.eventPassBg && String(o.eventPassBg).trim()),
          regStartDate: o.regStartDate || '',
          regEndDate: o.regEndDate || '',
          eventPassAnim: sanitizeEventPassAnim(o.eventPassAnim),
          status: o.status,
          isFrozen: isEventElapsed(o.eventDate),
          totalParticipants: evRows.length,
          checkedInCount: checkedIn,
          pendingCount: evRows.length - checkedIn,
          lastUpdated: o.lastUpdated,
          participantLink: shareUrl,
          checkInLink: buildCheckInUrl(baseUrl, o.eventId),
          linkSaved: Boolean(o.participantLink)
        };
      });
    return { ok: true, token, user, events, webAppUrl: baseUrl };
  }

  function getNextEventSerialNumber(db, eventId) {
    const evRows = db.participants.filter((p) => p.eventId === eventId);
    let maxSr = 0;
    evRows.forEach((p) => {
      const sr = Number(p.serialNumber);
      if (!isNaN(sr) && sr > maxSr) maxSr = sr;
    });
    return Math.max(evRows.length, maxSr) + 1;
  }

  function resolveParticipantSerial(db, participant) {
    const sr = Number(participant && participant.serialNumber);
    if (!isNaN(sr) && sr > 0) return sr;
    const evRows = db.participants.filter((p) => p.eventId === participant.eventId);
    const idx = evRows.indexOf(participant);
    return idx >= 0 ? (evRows.length - idx) : 1;
  }

  function buildEventDashboard(db, rec, baseUrl) {
    const settings = recToSettings(rec);
    const fields = getFieldsForEvent(rec);
    const eventId = rec ? rec.eventId : 'EVT-001';
    const evRows = db.participants.filter((p) => p.eventId === eventId);
    const checkedIn = evRows.filter((p) => p.status === 'Checked In').length;
    const choiceBreakdowns = {};
    fields.forEach((fld) => {
      if ((fld.type === 'radio' || fld.type === 'select') && fld.options && fld.options.length) {
        choiceBreakdowns[fld.label] = {};
        fld.options.forEach((opt) => { choiceBreakdowns[fld.label][opt] = 0; });
      }
    });
    evRows.forEach((r) => {
      fields.forEach((fld) => {
        if (choiceBreakdowns[fld.label]) {
          const val = String((r.values && r.values[fld.id]) || '').trim();
          if (val) choiceBreakdowns[fld.label][val] = (choiceBreakdowns[fld.label][val] || 0) + 1;
        }
      });
    });
    const shareUrl = (rec && rec.participantLink)
      ? rec.participantLink.replace(/([?&])(mode|role)=participant(&|$)/i, (_, p1, p2, p3) => (p3 ? p1 : '')).replace(/[?&]$/, '')
      : buildShareUrl(baseUrl, eventId, rec);

    return {
      ok: true,
      eventId,
      nextSerialNumber: getNextEventSerialNumber(db, eventId),
      organizerId: rec ? rec.organizerId : '',
      organizerName: settings.organizerName,
      settings,
      fields,
      isFrozen: isEventElapsed(settings.eventDate),
      shareUrl,
      participantLink: shareUrl,
      checkInUrl: buildCheckInUrl(baseUrl, eventId),
      checkInLink: buildCheckInUrl(baseUrl, eventId),
      linkSaved: Boolean(rec && rec.participantLink),
      webAppUrl: baseUrl,
      stats: {
        total: evRows.length,
        checkedIn,
        pending: evRows.length - checkedIn,
        choiceBreakdowns
      },
      attendees: evRows.map((r, idx) => ({
        serialNumber: Number(r.serialNumber) || (evRows.length - idx),
        timestamp: r.timestamp,
        eventId: r.eventId,
        ackNo: r.ackNo,
        displayName: (r.values && r.values.name) || (fields[0] && r.values && r.values[fields[0].id]) || r.ackNo,
        name: (r.values && r.values.name) || '',
        age: (r.values && r.values.age) || '',
        sex: (r.values && r.values.sex) || '',
        address: (r.values && r.values.address) || '',
        mobile: (r.values && r.values.mobile) || '',
        profession: (r.values && r.values.profession) || '',
        values: r.values || {},
        status: r.status,
        checkInTime: r.checkInTime || ''
      }))
    };
  }

  function extractAck(raw) {
    const upper = String(raw || '').trim().toUpperCase();
    const m = upper.match(/ACK-\d{4}-\d{4}-[A-Z0-9]{4,8}/);
    return m ? m[0] : upper.replace(/\s+/g, '');
  }

  function checkInForEvent(db, rec, rawInput) {
    if (isEventElapsed(rec.eventDate)) {
      throw new Error('Check-in is frozen because the Date of Event has elapsed.');
    }
    const target = extractAck(rawInput);
    if (!target) throw new Error('Please enter or scan a valid Acknowledgement Number.');
    const found = db.participants.find((p) => p.eventId === rec.eventId && p.ackNo.toUpperCase() === target);
    if (!found) {
      throw new Error(`No participant found in ${rec.eventId} with Acknowledgement Number: ${target}.`);
    }
    const fields = getFieldsForEvent(rec);
    const dispName = (found.values && found.values.name) || (fields[0] && found.values && found.values[fields[0].id]) || found.ackNo;
    const serialNumber = resolveParticipantSerial(db, found);
    const alreadyCheckedIn = found.status === 'Checked In';
    if (!alreadyCheckedIn) {
      found.status = 'Checked In';
      found.checkInTime = nowFormatted();
      saveDb(db);
    }
    return {
      ok: true,
      alreadyCheckedIn,
      eventId: rec.eventId,
      attendee: {
        serialNumber,
        ackNo: found.ackNo,
        name: dispName,
        values: found.values || {},
        status: 'Checked In',
        checkInTime: found.checkInTime
      }
    };
  }

  function updateSettingsForEvent(db, rec, input) {
    if (isEventElapsed(rec.eventDate)) {
      throw new Error('Event settings are frozen because the Date of Event has elapsed.');
    }
    const eventName = String(input.eventName || '').trim();
    const eventDate = String(input.eventDate || '').trim();
    if (eventName.length < 2) throw new Error('Event Name must be at least 2 characters.');
    if (!/^\d{4}-\d{2}-\d{2}$/.test(eventDate)) throw new Error('Please choose a valid Date of Event.');
    rec.eventName = eventName;
    rec.eventSubtitle = String(input.eventSubtitle || '').trim();
    rec.organizerName = String(input.organizerName || rec.organizerName).trim();
    rec.eventDate = eventDate;
    rec.eventTime = String(input.eventTime || '').trim();
    rec.eventPlace = String(input.eventPlace || '').trim();
    if (Object.prototype.hasOwnProperty.call(input, 'eventLogo')) {
      const rawLogo = String(input.eventLogo || '').trim();
      if (rawLogo && !/^data:image\/(png|jpeg|jpg|webp|gif);base64,[A-Za-z0-9+/=]+$/i.test(rawLogo) && !/^https:\/\/[^\s"'<>]+$/i.test(rawLogo)) {
        throw new Error('Unsupported event logo format.');
      }
      rec.eventLogo = rawLogo;
    }
    const visualMode = String(input.visualBgMode || '').trim().toLowerCase();
    if (Object.prototype.hasOwnProperty.call(input, 'eventTheme')) {
      rec.eventTheme = sanitizeEventTheme(input.eventTheme);
    }
    if (Object.prototype.hasOwnProperty.call(input, 'eventPassBg')) {
      const rawBg = String(input.eventPassBg || '').trim();
      if (rawBg && !/^data:image\/(png|jpeg|jpg|webp);base64,[A-Za-z0-9+/=]+$/i.test(rawBg) && !/^https:\/\/[^\s"'<>]+$/i.test(rawBg)) {
        throw new Error('Unsupported pass background format.');
      }
      rec.eventPassBg = rawBg;
    }
    if (visualMode === 'theme') {
      rec.eventPassBg = '';
    } else if (visualMode === 'custom' && !String(rec.eventPassBg || '').trim()) {
      throw new Error('Please upload a Custom Participant Pass & Event Card Background Photo for Option 2, or select Option 1 (Event Card & Participant Pass Theme).');
    }
    const nextRegStart = Object.prototype.hasOwnProperty.call(input, 'regStartDate')
      ? sanitizeOptionalIsoDate(input.regStartDate, 'Registration Start Date')
      : (rec.regStartDate || '');
    const nextRegEnd = Object.prototype.hasOwnProperty.call(input, 'regEndDate')
      ? sanitizeOptionalIsoDate(input.regEndDate, 'Registration End Date')
      : (rec.regEndDate || '');
    validateRegistrationWindow(nextRegStart, nextRegEnd, eventDate);
    rec.regStartDate = nextRegStart;
    rec.regEndDate = nextRegEnd;
    if (Object.prototype.hasOwnProperty.call(input, 'eventPassAnim')) {
      rec.eventPassAnim = sanitizeEventPassAnim(input.eventPassAnim);
    }
    if (Object.prototype.hasOwnProperty.call(input, 'enableCertificate')) {
      rec.enableCertificate = input.enableCertificate !== false && String(input.enableCertificate).toLowerCase() !== 'false' && String(input.enableCertificate).toLowerCase() !== 'no';
    }
    if (Object.prototype.hasOwnProperty.call(input, 'certBg')) {
      const rawCertBg = String(input.certBg || '').trim();
      if (rawCertBg && rawCertBg.length > 46000) {
        throw new Error('Certificate background image is too large for storage. Please upload a smaller JPG, PNG, or WebP image.');
      }
      if (rawCertBg && !/^data:image\/(png|jpeg|jpg|webp);base64,[A-Za-z0-9+/=]+$/i.test(rawCertBg) && !/^https:\/\/[^\s"'<>]+$/i.test(rawCertBg)) {
        throw new Error('Unsupported certificate background format.');
      }
      rec.certBg = rawCertBg;
    }
    if (Object.prototype.hasOwnProperty.call(input, 'certConfig')) {
      rec.certConfig = (input.certConfig && typeof input.certConfig === 'object') ? Object.assign({}, input.certConfig) : null;
    }
    if (Object.prototype.hasOwnProperty.call(input, 'sponsors')) {
      rec.sponsors = sanitizeEventSponsors(input.sponsors);
    }
    if (Object.prototype.hasOwnProperty.call(input, 'certSignImg')) {
      const rawSig = String(input.certSignImg || '').trim();
      if (rawSig && rawSig.length > 28000) {
        throw new Error('Authorized signatory image is too large for storage. Please upload a smaller PNG or JPG image.');
      }
      rec.certSignImg = rawSig;
    }
    rec.status = isEventElapsed(eventDate) ? 'Concluded' : 'Active';
    rec.lastUpdated = nowFormatted();
    rec.participantLink = buildShareUrl(getBaseUrl(), rec.eventId, rec);
    saveDb(db);
    return { ok: true, eventId: rec.eventId, settings: recToSettings(rec), isFrozen: isEventElapsed(rec.eventDate) };
  }

  function sanitizeFields(rawFields) {
    if (!Array.isArray(rawFields) || !rawFields.length) throw new Error('At least one registration field is required.');
    const seen = new Set();
    return rawFields.map((f, idx) => {
      const label = String(f.label || '').trim();
      if (!label) throw new Error(`Field #${idx + 1} label is required.`);
      const type = ALLOWED_FIELD_TYPES.includes(String(f.type || '').toLowerCase()) ? String(f.type).toLowerCase() : 'text';
      let id = String(f.id || label).toLowerCase().replace(/[^a-z0-9]+/g, '_').replace(/^_|_$/g, '') || `field_${idx + 1}`;
      while (seen.has(id)) id += '_' + (idx + 1);
      seen.add(id);
      const options = (type === 'radio' || type === 'select')
        ? (Array.isArray(f.options) ? f.options : String(f.options || '').split(',')).map((s) => String(s).trim()).filter(Boolean)
        : [];
      if ((type === 'radio' || type === 'select') && options.length < 2) {
        throw new Error(`"${label}" must have at least 2 options.`);
      }
      return { id, label, type, required: Boolean(f.required), placeholder: String(f.placeholder || '').trim(), options };
    });
  }

  function buildPdfBase64(dashboard) {
    const s = dashboard.settings || {};
    const st = dashboard.stats || {};
    const pdfEsc = (str) => String(str == null ? '' : str).replace(/[^\x20-\x7E]/g, ' ').replace(/\\/g, '\\\\').replace(/\(/g, '\\(').replace(/\)/g, '\\)');
    const trunc = (str, n) => { const v = String(str || ''); return v.length > n ? v.slice(0, n - 1) + '.' : v; };

    const cmds = [];
    const tx = (f, sz, x, y, text) => cmds.push(`BT /${f} ${sz} Tf ${x} ${y} Td (${pdfEsc(text)}) Tj ET`);
    cmds.push('0.118 0.227 0.541 rg 36 742 523 64 re f');
    cmds.push('1 1 1 rg');
    tx('F2', 14, 48, 785, `${trunc(s.eventName || 'Event', 46)} - Participants Summary (${dashboard.eventId})`);
    tx('F1', 9, 48, 767, trunc([s.organizerName ? `Organizer: ${s.organizerName}` : '', s.eventDate ? `Date: ${s.eventDate}` : '', s.eventTime, s.eventPlace].filter(Boolean).join('  |  '), 98));
    tx('F1', 8.5, 48, 752, `Status: ${dashboard.isFrozen ? 'Concluded (Frozen)' : 'Active'}   |   Generated: ${nowFormatted()}`);

    cmds.push('0.95 0.96 0.98 rg 36 692 523 40 re f 0.8 0.84 0.9 RG 0.8 w 36 692 523 40 re S 0.06 0.09 0.16 rg');
    tx('F2', 10, 50, 714, `Total Registered: ${st.total || 0}`);
    tx('F2', 10, 210, 714, `Checked In: ${st.checkedIn || 0}`);
    tx('F2', 10, 360, 714, `Pending: ${st.pending || 0}`);

    const previewFields = (dashboard.fields || []).slice(0, 3);
    let y = 670;
    cmds.push('0.118 0.227 0.541 rg 36 660 523 20 re f 1 1 1 rg');
    tx('F2', 8.5, 40, 667, 'Sr.');
    tx('F2', 8.5, 66, 667, 'Ack Number');
    previewFields.forEach((f, i) => tx('F2', 8.5, 168 + i * 98, 667, trunc(f.label, 15)));
    tx('F2', 8.5, 468, 667, 'Status / Check-In');

    y = 642;
    const list = (dashboard.attendees || []).slice().reverse().slice(0, 28);
    list.forEach((a, idx) => {
      if (idx % 2 === 1) cmds.push(`0.97 0.98 0.99 rg 36 ${y - 5} 523 18 re f`);
      cmds.push('0.06 0.09 0.16 rg');
      tx('F2', 8, 40, y, String(a.serialNumber || (idx + 1)));
      tx('F1', 8, 66, y, trunc(a.ackNo, 19));
      previewFields.forEach((f, i) => tx('F1', 8, 168 + i * 98, y, trunc((a.values && a.values[f.id]) || '-', 16)));
      tx('F1', 8, 468, y, trunc(a.checkInTime ? `${a.status} (${a.checkInTime.slice(-5)})` : a.status, 18));
      y -= 20;
    });

    if (!list.length) {
      cmds.push('0.35 0.4 0.48 rg');
      tx('F1', 9.5, 48, 636, 'No participants registered for this event yet.');
    }

    const stream = cmds.join('\n');
    const objs = [
      '1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj',
      '2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj',
      '3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 4 0 R /F2 5 0 R >> >> /Contents 6 0 R >> endobj',
      '4 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> endobj',
      '5 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >> endobj',
      `6 0 obj << /Length ${utf8Bytes(stream).length} >> stream\n${stream}\nendstream endobj`
    ];
    let pdf = '%PDF-1.4\n';
    const offsets = [0];
    objs.forEach((o) => { offsets.push(utf8Bytes(pdf).length); pdf += o + '\n'; });
    const xrefPos = utf8Bytes(pdf).length;
    pdf += `xref\n0 ${objs.length + 1}\n0000000000 65535 f \n`;
    for (let i = 1; i < offsets.length; i++) pdf += String(offsets[i]).padStart(10, '0') + ' 00000 n \n';
    pdf += `trailer << /Size ${objs.length + 1} /Root 1 0 R >>\nstartxref\n${xrefPos}\n%%EOF`;

    const slug = String(s.eventName || 'Event').replace(/[^a-zA-Z0-9]+/g, '-').replace(/^-|-$/g, '').slice(0, 40) || 'Event';
    return {
      ok: true,
      filename: `${slug}-${dashboard.eventId}-Participants-Summary-${s.eventDate || getTodayIso()}.pdf`,
      mimeType: 'application/pdf',
      base64: toBase64(pdf)
    };
  }

  /* ============================================================
   * RPC Dispatcher (All 23 Portal Backend Endpoints)
   * ============================================================ */
  function handleRpc(fn, args, baseUrl) {
    const db = ensureDb();

    switch (fn) {
      case 'getEventCertificateAssets': {
        const targetId = String(args[0] || '').trim();
        const rec = (targetId ? getEventRecordById(db, targetId) : null) || getActiveOrganizerRecord(db);
        const settings = rec ? recToSettings(rec) : {};
        return {
          ok: true,
          eventId: rec ? rec.eventId : targetId,
          certBg: settings.certBg || '',
          certSignImg: settings.certSignImg || ''
        };
      }

      case 'userSignUp': {
        const input = args[0] || {};
        const fullName = String(input.fullName || '').trim();
        const email = String(input.email || '').trim().toLowerCase();
        const mobile = String(input.mobile || '').trim();
        const password = String(input.password || '');
        if (fullName.length < 2) throw new Error('Please enter your full name.');
        if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) throw new Error('Please enter a valid email address.');
        if (mobile.replace(/\D/g, '').length < 7) throw new Error('Please enter a valid mobile number.');
        if (password.length < 6) throw new Error('Password must be at least 6 characters.');
        if (db.users.some((u) => u.email.toLowerCase() === email)) {
          appendLoginLog(db, 'Sign Up', '—', fullName, email, mobile, 'Failed', 'Duplicate email address');
          saveDb(db);
          throw new Error('An account with this email already exists. Please Sign In.');
        }
        const nextNum = db.users.reduce((m, u) => Math.max(m, parseInt(String(u.userId).replace(/\D/g, ''), 10) || 0), 0) + 1;
        const userId = `USR-${String(nextNum).padStart(3, '0')}`;
        const salt = randomHex(16);
        const now = nowFormatted();
        const newUser = {
          userId, fullName, email, mobile,
          passwordSalt: salt,
          passwordHash: hashPassword(password, salt),
          status: 'Active',
          loginCount: 1,
          createdAt: now,
          lastLogin: now,
          lastPasswordReset: ''
        };
        db.users.push(newUser);
        appendLoginLog(db, 'Sign Up', userId, fullName, email, mobile, 'Success', 'New user account created');
        saveDb(db);
        const token = issueUserSessionToken(userId, email);
        return buildUserWorkspaceResponse(db, { userId, fullName, email, mobile }, token, baseUrl);
      }

      case 'userSignIn': {
        const email = String(args[0] || '').trim().toLowerCase();
        const password = String(args[1] || '');
        const u = db.users.find((x) => x.email.toLowerCase() === email);
        if (!u) {
          appendLoginLog(db, 'Sign In', '—', '—', email, '—', 'Failed', 'Account not found');
          saveDb(db);
          throw new Error('No account found for that email address. Please Sign Up first.');
        }
        if (u.status === 'Disabled') {
          appendLoginLog(db, 'Sign In', u.userId, u.fullName, u.email, u.mobile, 'Blocked', 'Account disabled by Portal Admin');
          saveDb(db);
          throw new Error('This user account has been disabled by the Portal Admin.');
        }
        if (hashPassword(password, u.passwordSalt) !== u.passwordHash) {
          appendLoginLog(db, 'Sign In', u.userId, u.fullName, u.email, u.mobile, 'Failed', 'Incorrect password');
          saveDb(db);
          throw new Error('Incorrect password. Try again or use Forgot Password.');
        }
        u.loginCount = (u.loginCount || 0) + 1;
        u.lastLogin = nowFormatted();
        appendLoginLog(db, 'Sign In', u.userId, u.fullName, u.email, u.mobile, 'Success', `Login #${u.loginCount}`);
        saveDb(db);
        const token = issueUserSessionToken(u.userId, u.email);
        return buildUserWorkspaceResponse(db, { userId: u.userId, fullName: u.fullName, email: u.email, mobile: u.mobile }, token, baseUrl);
      }

      case 'userForgotPassword': {
        const email = String(args[0] || '').trim().toLowerCase();
        const mobile = String(args[1] || '').trim();
        const newPassword = String(args[2] || '');
        const mobDigits = mobile.replace(/\D/g, '');
        const u = db.users.find((x) => x.email.toLowerCase() === email);
        if (!u) {
          appendLoginLog(db, 'Password Reset', '—', '—', email, mobile || '—', 'Failed', 'Account not found');
          saveDb(db);
          throw new Error('No account found for that email address.');
        }
        if (u.status === 'Disabled') {
          appendLoginLog(db, 'Password Reset', u.userId, u.fullName, u.email, u.mobile, 'Blocked', 'Account disabled by Portal Admin');
          saveDb(db);
          throw new Error('This user account has been disabled by the Portal Admin.');
        }
        const sd = String(u.mobile || '').replace(/\D/g, '');
        if (!mobDigits || (sd !== mobDigits && sd.slice(-10) !== mobDigits.slice(-10))) {
          appendLoginLog(db, 'Password Reset', u.userId, u.fullName, u.email, mobile || '—', 'Failed', 'Registered mobile number mismatch');
          saveDb(db);
          throw new Error('Registered mobile number does not match this account.');
        }
        if (newPassword.length < 6) throw new Error('New password must be at least 6 characters.');
        const salt = randomHex(16);
        u.passwordSalt = salt;
        u.passwordHash = hashPassword(newPassword, salt);
        u.lastPasswordReset = nowFormatted();
        appendLoginLog(db, 'Password Reset', u.userId, u.fullName, u.email, u.mobile, 'Success', 'Password reset via Forgot Password');
        saveDb(db);
        return { ok: true, message: 'Your password has been reset successfully. You can now Sign In with your new password.' };
      }

      case 'getUserWorkspace': {
        const token = args[0];
        const user = assertUserSession(db, token);
        return buildUserWorkspaceResponse(db, user, token, baseUrl);
      }

      case 'createUserEvent': {
        const token = args[0];
        const input = args[1] || {};
        const user = assertUserSession(db, token);
        const eventName = String(input.eventName || '').trim();
        const eventDate = String(input.eventDate || '').trim();
        const organizerName = String(input.organizerName || user.fullName).trim();
        const organizerPin = String(input.organizerPin || CONFIG.ORGANIZER_PIN).trim();
        if (eventName.length < 2) throw new Error('Event Name must be at least 2 characters.');
        if (!/^\d{4}-\d{2}-\d{2}$/.test(eventDate)) throw new Error('Please choose a valid Date of Event.');
        if (organizerPin.length < 4) throw new Error('Event Check-In PIN must be at least 4 characters.');

        let maxOrg = db.organizers.length;
        let maxEvt = db.organizers.length;
        db.organizers.forEach((o) => {
          const mo = String(o.organizerId).match(/ORG-(\d+)/i);
          if (mo) maxOrg = Math.max(maxOrg, Number(mo[1]));
          const me = String(o.eventId).match(/EVT-(\d+)/i);
          if (me) maxEvt = Math.max(maxEvt, Number(me[1]));
        });
        const organizerId = `ORG-${String(maxOrg + 1).padStart(3, '0')}`;
        const eventId = `EVT-${String(maxEvt + 1).padStart(3, '0')}`;
        const cleanCreateRegStart = sanitizeOptionalIsoDate(input.regStartDate, 'Registration Start Date');
        const cleanCreateRegEnd = sanitizeOptionalIsoDate(input.regEndDate, 'Registration End Date');
        validateRegistrationWindow(cleanCreateRegStart, cleanCreateRegEnd, eventDate);
        const now = nowFormatted();
        const cleanCreateVisualMode = String(input.visualBgMode || '').trim().toLowerCase();
        const cleanCreatePassBg = cleanCreateVisualMode === 'theme' ? '' : String(input.eventPassBg || '').trim();
        if (cleanCreateVisualMode === 'custom' && !cleanCreatePassBg) {
          throw new Error('Please upload a Custom Participant Pass & Event Card Background Photo for Option 2, or select Option 1 (Event Card & Participant Pass Theme).');
        }
        const newRec = {
          organizerId,
          eventId,
          ownerUserId: user.userId,
          organizerName,
          organizerEmail: user.email,
          organizerMobile: user.mobile,
          organizerPin,
          eventName,
          eventSubtitle: String(input.eventSubtitle || '').trim(),
          eventDate,
          eventTime: String(input.eventTime || '').trim(),
          eventPlace: String(input.eventPlace || '').trim(),
          eventLogo: String(input.eventLogo || '').trim(),
          eventTheme: sanitizeEventTheme(input.eventTheme),
          eventPassBg: cleanCreatePassBg,
          regStartDate: sanitizeOptionalIsoDate(input.regStartDate, 'Registration Start Date'),
          regEndDate: sanitizeOptionalIsoDate(input.regEndDate, 'Registration End Date'),
          eventPassAnim: sanitizeEventPassAnim(input.eventPassAnim),
          enableCertificate: input.enableCertificate !== false,
          sponsors: sanitizeEventSponsors(input.sponsors),
          certSignImg: '',
          status: isEventElapsed(eventDate) ? 'Concluded' : 'Active',
          lastUpdated: now,
          fields: cloneDefaultFields(),
          participantLink: ''
        };
        newRec.participantLink = buildShareUrl(baseUrl, eventId, newRec);
        db.organizers.push(newRec);
        saveDb(db);
        const ws = buildUserWorkspaceResponse(db, user, token, baseUrl);
        ws.createdEventId = eventId;
        ws.createdEvent = ws.events.find((e) => e.eventId === eventId) || null;
        return ws;
      }

      case 'saveEventShareAssets': {
        const [token, eventId, customLink] = args;
        const user = assertUserSession(db, token);
        const rec = assertUserOwnsEvent(db, user, eventId);
        const finalLink = (customLink && /^https?:\/\//i.test(String(customLink).trim()))
          ? String(customLink).trim()
          : buildShareUrl(baseUrl, rec.eventId, rec);
        rec.participantLink = finalLink;
        rec.lastUpdated = nowFormatted();
        saveDb(db);
        const ws = buildUserWorkspaceResponse(db, user, token, baseUrl);
        return { ok: true, eventId: rec.eventId, eventName: rec.eventName, shareUrl: finalLink, savedAt: rec.lastUpdated, events: ws.events };
      }

      case 'getUserEventDashboard': {
        const user = assertUserSession(db, args[0]);
        const rec = assertUserOwnsEvent(db, user, args[1]);
        return buildEventDashboard(db, rec, baseUrl);
      }

      case 'checkInUserEventAttendee': {
        const user = assertUserSession(db, args[0]);
        const rec = assertUserOwnsEvent(db, user, args[1]);
        return checkInForEvent(db, rec, args[2]);
      }

      case 'undoUserEventCheckIn': {
        const user = assertUserSession(db, args[0]);
        const rec = assertUserOwnsEvent(db, user, args[1]);
        if (isEventElapsed(rec.eventDate)) {
          throw new Error('Check-in status is frozen because the Date of Event has elapsed.');
        }
        const ack = extractAck(args[2]);
        const found = db.participants.find((p) => p.eventId === rec.eventId && p.ackNo.toUpperCase() === ack);
        if (!found) throw new Error(`No participant found for this event with Acknowledgement Number: ${ack}`);
        found.status = 'Registered';
        found.checkInTime = '';
        saveDb(db);
        return {
          ok: true,
          eventId: rec.eventId,
          ackNo: found.ackNo,
          status: 'Registered',
          dashboard: buildEventDashboard(db, rec, baseUrl)
        };
      }

      case 'updateUserEventSettings': {
        const user = assertUserSession(db, args[0]);
        const rec = assertUserOwnsEvent(db, user, args[1]);
        return updateSettingsForEvent(db, rec, args[2] || {});
      }

      case 'updateUserEventFields': {
        const user = assertUserSession(db, args[0]);
        const rec = assertUserOwnsEvent(db, user, args[1]);
        if (isEventElapsed(rec.eventDate)) throw new Error('Registration fields are frozen because the Date of Event has elapsed.');
        rec.fields = sanitizeFields(args[2]);
        rec.lastUpdated = nowFormatted();
        saveDb(db);
        return buildEventDashboard(db, rec, baseUrl);
      }

      case 'updateUserEventParticipant': {
        const user = assertUserSession(db, args[0]);
        const rec = assertUserOwnsEvent(db, user, args[1]);
        const settings = recToSettings(rec);
        if (isEventElapsed(settings.eventDate)) {
          throw new Error('Participant details are frozen because the Date of Event has elapsed.');
        }
        const cleanAck = String(args[2] || '').trim();
        if (!cleanAck) throw new Error('Acknowledgement Number is required.');
        const payload = args[3] || {};
        const fields = getFieldsForEvent(rec);
        const cleaned = {};
        for (const f of fields) {
          const raw = payload[f.id] != null ? String(payload[f.id]).trim() : '';
          if (f.required && !raw) throw new Error(`Please fill in "${f.label}".`);
          if (raw) {
            if (f.type === 'number') {
              const num = Number(raw);
              if (Number.isNaN(num)) throw new Error(`"${f.label}" must be a valid number.`);
              if (f.id === 'age' && (!Number.isInteger(num) || num < 1 || num > 120)) {
                throw new Error('Please enter a valid age between 1 and 120.');
              }
              cleaned[f.id] = String(num);
            } else if (f.type === 'tel') {
              const digits = raw.replace(/\D/g, '');
              if (digits.length < 7 || digits.length > 15) {
                throw new Error(`Please enter a valid phone number for "${f.label}" (7 to 15 digits).`);
              }
              cleaned[f.id] = raw;
            } else if (f.type === 'email') {
              if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(raw)) {
                throw new Error(`Please enter a valid email address for "${f.label}".`);
              }
              cleaned[f.id] = raw;
            } else if ((f.type === 'radio' || f.type === 'select') && f.options && f.options.length && !f.options.includes(raw)) {
              throw new Error(`Please choose a valid option for "${f.label}".`);
            } else {
              cleaned[f.id] = raw.slice(0, 500);
            }
          } else {
            cleaned[f.id] = '';
          }
        }

        const participant = db.participants.find(
          (p) => p.eventId === rec.eventId && String(p.ackNo || '').trim().toLowerCase() === cleanAck.toLowerCase()
        );
        if (!participant) {
          throw new Error(`Participant "${cleanAck}" was not found in event ${rec.eventId}.`);
        }

        // Prevent creating duplicates against OTHER participants in the same event
        const normText = (v) => String(v == null ? '' : v).trim().toLowerCase().replace(/\s+/g, ' ');
        const normPhone = (v) => String(v == null ? '' : v).replace(/\D/g, '');
        const phonesMatch = (a, b) => {
          if (!a || !b || a.length < 7 || b.length < 7) return false;
          if (a === b) return true;
          return a.length >= 10 && b.length >= 10 && a.slice(-10) === b.slice(-10);
        };
        const nonEmptyFields = fields.filter((f) => normText(cleaned[f.id]) !== '');
        const others = db.participants.filter(
          (p) => p.eventId === rec.eventId && String(p.ackNo || '').trim().toLowerCase() !== cleanAck.toLowerCase()
        );
        for (const existing of others) {
          const exVals = existing.values || {};
          const exSr = resolveParticipantSerial(db, existing);
          const srHint = exSr ? ` (Serial No. #${exSr})` : '';
          for (const f of fields) {
            const fid = String(f.id || '').toLowerCase();
            const flbl = String(f.label || '').toLowerCase();
            if (f.type === 'tel' || /mobile|phone/.test(fid) || /mobile|phone/.test(flbl)) {
              if (phonesMatch(normPhone(cleaned[f.id]), normPhone(exVals[f.id]))) {
                throw new Error(`Another participant is already registered for this event with this ${f.label}${srHint}.`);
              }
            }
            if (f.type === 'email' || /email/.test(fid) || /email/.test(flbl)) {
              const incEm = normText(cleaned[f.id]);
              const exEm = normText(exVals[f.id]);
              if (incEm && exEm && incEm === exEm) {
                throw new Error(`Another participant is already registered for this event with this ${f.label}${srHint}.`);
              }
            }
          }
          if (nonEmptyFields.length > 0) {
            const allMatch = nonEmptyFields.every((f) => {
              if (f.type === 'tel') return phonesMatch(normPhone(cleaned[f.id]), normPhone(exVals[f.id]));
              return normText(cleaned[f.id]) === normText(exVals[f.id]);
            });
            if (allMatch) {
              throw new Error(`Another participant with the same details is already registered for this event${srHint}.`);
            }
          }
        }

        const srNo = resolveParticipantSerial(db, participant);
        const qrLines = [`EVENT: ${settings.eventName.slice(0, 65)}`, `SR NO: #${srNo}`, `ACK: ${participant.ackNo}`];
        fields.forEach((f) => {
          if (cleaned[f.id]) qrLines.push(`${f.label.toUpperCase().slice(0, 14)}: ${String(cleaned[f.id]).slice(0, 48)}`);
        });
        participant.values = Object.assign({}, participant.values || {}, cleaned);
        participant.qrPayload = qrLines.slice(0, 6).join('\n');
        saveDb(db);
        return {
          ok: true,
          eventId: rec.eventId,
          ackNo: participant.ackNo,
          dashboard: buildEventDashboard(db, rec, baseUrl)
        };
      }

      case 'deleteUserEventParticipant': {
        const user = assertUserSession(db, args[0]);
        const rec = assertUserOwnsEvent(db, user, args[1]);
        const settings = recToSettings(rec);
        if (isEventElapsed(settings.eventDate)) {
          throw new Error('Participants cannot be deleted because the Date of Event has elapsed.');
        }
        const cleanAck = String(args[2] || '').trim();
        if (!cleanAck) throw new Error('Acknowledgement Number is required.');

        const idx = db.participants.findIndex(
          (p) => p.eventId === rec.eventId && String(p.ackNo || '').trim().toLowerCase() === cleanAck.toLowerCase()
        );
        if (idx === -1) {
          throw new Error(`Participant "${cleanAck}" was not found in event ${rec.eventId}.`);
        }

        const removed = db.participants.splice(idx, 1)[0];
        saveDb(db);
        return {
          ok: true,
          eventId: rec.eventId,
          deletedAckNo: removed.ackNo,
          dashboard: buildEventDashboard(db, rec, baseUrl)
        };
      }

      case 'exportUserEventPdf': {
        const user = assertUserSession(db, args[0]);
        const rec = assertUserOwnsEvent(db, user, args[1]);
        return buildPdfBase64(buildEventDashboard(db, rec, baseUrl));
      }

      case 'submitRegistration': {
        const payload = args[0] || {};
        const rec = (args[1] ? getEventRecordById(db, args[1]) : null) || getActiveOrganizerRecord(db);
        const settings = recToSettings(rec);
        const targetEventId = rec ? rec.eventId : 'EVT-001';
        assertRegistrationWindowOpen(settings);
        const fields = getFieldsForEvent(rec);
        const cleaned = {};
        for (const f of fields) {
          const raw = payload[f.id] != null ? String(payload[f.id]).trim() : '';
          if (f.required && !raw) throw new Error(`Please fill in "${f.label}".`);
          cleaned[f.id] = raw;
        }

        // Prevent duplicate / repeat participant registration within the same event
        const normText = (v) => String(v == null ? '' : v).trim().toLowerCase().replace(/[.,\-_]+/g, ' ').replace(/\s+/g, ' ');
        const normPhone = (v) => String(v == null ? '' : v).replace(/\D/g, '');
        const phonesMatch = (a, b) => {
          if (!a || !b || a.length < 7 || b.length < 7) return false;
          if (a === b) return true;
          return a.length >= 10 && b.length >= 10 && a.slice(-10) === b.slice(-10);
        };
        const targetEvUpper = String(targetEventId || '').trim().toUpperCase();
        const nonEmptyFields = fields.filter((f) => normText(cleaned[f.id]) !== '');
        const existingInEvent = db.participants.filter((p) => String(p.eventId || '').trim().toUpperCase() === targetEvUpper);
        for (const existing of existingInEvent) {
          const exVals = existing.values || {};
          const exSr = resolveParticipantSerial(db, existing);
          const srHint = exSr ? ` (Serial No. #${exSr})` : '';

          for (const f of fields) {
            const fid = String(f.id || '').toLowerCase();
            const flbl = String(f.label || '').toLowerCase();
            if (f.type === 'tel' || /mobile|phone|whatsapp|contact|cell|\btel\b/.test(fid) || /mobile|phone|whatsapp|contact|cell|\btel\b/.test(flbl)) {
              const incPh = normPhone(cleaned[f.id]);
              const exPh = normPhone(exVals[f.id]);
              if (phonesMatch(incPh, exPh)) {
                throw new Error(`You are already registered for this event with this ${f.label}${srHint}. Duplicate registration is not allowed — use "Already Registered? View My QR Pass" to view your pass.`);
              }
            }
            if (f.type === 'email' || /e-?mail/.test(fid) || /e-?mail/.test(flbl)) {
              const incEm = normText(cleaned[f.id]);
              const exEm = normText(exVals[f.id]);
              if (incEm && exEm && incEm === exEm) {
                throw new Error(`You are already registered for this event with this ${f.label}${srHint}. Duplicate registration is not allowed — use "Already Registered? View My QR Pass" to view your pass.`);
              }
            }
          }

          if (nonEmptyFields.length > 0) {
            const allMatch = nonEmptyFields.every((f) => {
              const fid = String(f.id || '').toLowerCase();
              const flbl = String(f.label || '').toLowerCase();
              const isPhone = f.type === 'tel' || /mobile|phone|whatsapp|contact|cell|\btel\b/.test(fid) || /mobile|phone|whatsapp|contact|cell|\btel\b/.test(flbl);
              if (isPhone) return phonesMatch(normPhone(cleaned[f.id]), normPhone(exVals[f.id]));
              return normText(cleaned[f.id]) === normText(exVals[f.id]);
            });
            if (allMatch) {
              throw new Error(`A participant with the same details is already registered for this event${srHint}. Duplicate registration is not allowed.`);
            }
          }
        }

        const serialNumber = getNextEventSerialNumber(db, targetEventId);
        const alpha = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
        let suf = '';
        for (let i = 0; i < 4; i++) suf += alpha[randomInt(alpha.length)];
        const ackNo = `ACK-${new Date().getFullYear()}-${String(db.participants.length + 1).padStart(4, '0')}-${suf}`;
        const qrLines = [`EVENT: ${settings.eventName.slice(0, 65)}`, `SR NO: #${serialNumber}`, `ACK: ${ackNo}`];
        fields.forEach((f) => {
          if (cleaned[f.id]) qrLines.push(`${f.label.toUpperCase().slice(0, 14)}: ${String(cleaned[f.id]).slice(0, 48)}`);
        });
        const qrPayload = qrLines.slice(0, 6).join('\n');
        db.participants.unshift({
          serialNumber,
          timestamp: nowFormatted(),
          eventId: targetEventId,
          ackNo,
          values: cleaned,
          qrPayload,
          status: 'Registered',
          checkInTime: ''
        });
        saveDb(db);
        return {
          ok: true,
          eventId: targetEventId,
          serialNumber,
          nextSerialNumber: serialNumber + 1,
          acknowledgementNumber: ackNo,
          qrPayload,
          values: cleaned,
          fields,
          settings
        };
      }

      case 'lookupParticipantPass': {
        const [rawAck, rawVerify, eventId] = args;
        const rawPrimary = String(rawAck || '').trim();
        const ackMatch = rawPrimary.toUpperCase().match(/ACK-\d{4}-\d{4}-[A-Z0-9]{4,8}/);
        const looksLikePhone = !ackMatch && /^[+\d\s\-().]+$/.test(rawPrimary);
        const mobileDigits = looksLikePhone ? rawPrimary.replace(/\D/g, '') : '';
        const isMobileLookup = looksLikePhone && mobileDigits.length >= 7 && mobileDigits.length <= 15;
        const ack = isMobileLookup ? '' : extractAck(rawPrimary);
        const ver = String(rawVerify || '').trim();
        const verLow = ver.toLowerCase().replace(/\s+/g, ' ');
        const verDigits = ver.replace(/\D/g, '');
        if (!ack && !isMobileLookup) {
          throw new Error('Please enter a valid Acknowledgement Number (e.g., ACK-2026-0001-XXXX) or your registered Mobile Number.');
        }
        if (!ver) {
          throw new Error(isMobileLookup ? 'Please enter your registered Full Name to verify your identity.' : 'Please enter your registered Mobile Number or Full Name.');
        }
        const phonesMatch = (a, b) => a && b && a.length >= 7 && b.length >= 7 && (a === b || (a.length >= 10 && b.length >= 10 && a.slice(-10) === b.slice(-10)));
        const nameMatch = (stored, inp) => {
          const s = String(stored || '').toLowerCase().replace(/\s+/g, ' ').trim();
          return Boolean(s && (s === inp || (inp.length >= 3 && s.includes(inp))));
        };
        const pool = eventId ? db.participants.filter((p) => p.eventId === eventId) : db.participants;
        let found = null;
        let phoneHits = 0;

        if (!isMobileLookup) {
          found = pool.find((p) => p.ackNo.toUpperCase() === ack);
          if (!found) throw new Error(`No registration found for Acknowledgement Number: ${ack}`);
          const rec = getEventRecordById(db, found.eventId) || getActiveOrganizerRecord(db);
          const fields = getFieldsForEvent(rec);
          const matched = fields.some((f, idx) => {
            const v = String((found.values && found.values[f.id]) || '').trim();
            if (!v) return false;
            const isPh = f.type === 'tel' || /mobile|phone|whatsapp|contact|cell|\btel\b/i.test(`${f.id} ${f.label}`);
            if (isPh && verDigits.length >= 7) {
              return phonesMatch(v.replace(/\D/g, ''), verDigits);
            }
            return (f.id === 'name' || f.id === 'full_name' || f.type === 'email' || idx === 0 || /name/i.test(f.label)) && nameMatch(v, verLow);
          });
          if (!matched) throw new Error('Mobile Number or Full Name does not match this Acknowledgement Number.');
        } else {
          for (const p of pool) {
            const rec = getEventRecordById(db, p.eventId) || getActiveOrganizerRecord(db);
            const fields = getFieldsForEvent(rec);
            const hasPhone = fields.some((f) => {
              const isPh = f.type === 'tel' || /mobile|phone|whatsapp|contact|cell|\btel\b/i.test(`${f.id} ${f.label}`);
              if (!isPh) return false;
              const v = String((p.values && p.values[f.id]) || '').replace(/\D/g, '');
              return phonesMatch(v, mobileDigits);
            });
            if (!hasPhone) continue;
            phoneHits++;
            const hasName = fields.some((f, idx) => {
              const v = String((p.values && p.values[f.id]) || '').trim();
              return (f.id === 'name' || f.id === 'full_name' || f.type === 'email' || idx === 0 || /name/i.test(f.label)) && nameMatch(v, verLow);
            });
            if (hasName) {
              found = p;
              break;
            }
          }
          if (!found) {
            throw new Error(phoneHits > 0
              ? 'Registered Name does not match the registration found for this mobile number.'
              : `No registration found for Mobile Number: ${rawPrimary}`);
          }
        }

        const rec = getEventRecordById(db, found.eventId) || getActiveOrganizerRecord(db);
        const fields = getFieldsForEvent(rec);
        return {
          ok: true,
          eventId: found.eventId,
          serialNumber: resolveParticipantSerial(db, found),
          acknowledgementNumber: found.ackNo,
          qrPayload: found.qrPayload,
          values: found.values,
          status: found.status,
          checkInTime: found.checkInTime,
          fields,
          settings: recToSettings(rec)
        };
      }

      case 'getOrganizerDashboard': {
        const rec = assertOrganizerPin(db, args[0], args[1], args[2]);
        const full = buildEventDashboard(db, rec, baseUrl);
        const recentCheckedIn = (full.attendees || [])
          .filter((a) => a.status === 'Checked In')
          .slice(0, 20)
          .map((a) => ({
            serialNumber: a.serialNumber,
            ackNo: a.ackNo,
            displayName: a.displayName || a.name || a.ackNo,
            values: { name: a.displayName || a.name || '' },
            status: a.status,
            checkInTime: a.checkInTime || ''
          }));
        return {
          ok: true,
          checkInOnly: true,
          eventId: full.eventId,
          organizerId: full.organizerId,
          organizerName: full.organizerName,
          settings: full.settings,
          isFrozen: full.isFrozen,
          stats: {
            total: (full.stats && full.stats.total) || 0,
            checkedIn: (full.stats && full.stats.checkedIn) || 0,
            pending: (full.stats && full.stats.pending) || 0
          },
          attendees: recentCheckedIn
        };
      }

      case 'checkInAttendee': {
        const rec = assertOrganizerPin(db, args[0], '', args[2]);
        return checkInForEvent(db, rec, args[1]);
      }

      case 'updateEventSettings': {
        assertOrganizerPin(db, args[0], '', args[2]);
        throw new Error('Access restricted: Organizer PIN login grants QR & Acknowledgement Number check-in confirmation rights only. Sign in via User Login to edit event settings.');
      }

      case 'updateFormFields': {
        assertOrganizerPin(db, args[0], '', args[2]);
        throw new Error('Access restricted: Organizer PIN login grants QR & Acknowledgement Number check-in confirmation rights only. Sign in via User Login to manage event fields.');
      }

      case 'exportParticipantsPdf': {
        assertOrganizerPin(db, args[0], '', args[1]);
        throw new Error('Access restricted: Organizer PIN login grants QR & Acknowledgement Number check-in confirmation rights only. Sign in via User Login to download reports.');
      }

      case 'getPortalAdminData': {
        assertAdminPin(args[0]);
        const users = db.users.map((u) => {
          const eventsCount = db.organizers.filter((o) => o.ownerUserId === u.userId
            || (!o.ownerUserId && String(o.organizerEmail || '').toLowerCase() === u.email.toLowerCase())).length;
          return {
            userId: u.userId,
            fullName: u.fullName,
            email: u.email,
            mobile: u.mobile,
            status: u.status,
            loginCount: u.loginCount || 0,
            eventsCount,
            createdAt: u.createdAt,
            lastLogin: u.lastLogin,
            lastPasswordReset: u.lastPasswordReset || ''
          };
        });
        const activeRec = getActiveOrganizerRecord(db);
        const totalParticipants = db.participants.length;
        const checkedIn = db.participants.filter((p) => p.status === 'Checked In').length;
        return {
          ok: true,
          organizers: db.organizers,
          users,
          loginLogs: db.loginLogs.slice(0, 100),
          activeSettings: recToSettings(activeRec),
          isFrozen: isEventElapsed(activeRec ? activeRec.eventDate : ''),
          organizerSheetUrl: '',
          userLoginSheetUrl: '',
          participantsSheetUrl: '',
          participantStats: {
            total: totalParticipants,
            checkedIn
          },
          stats: {
            totalUsers: users.length,
            totalOrganizers: db.organizers.length,
            totalParticipants,
            checkedIn
          }
        };
      }

      case 'saveOrganizerRecord': {
        assertAdminPin(args[0]);
        const rec = args[1] || {};
        const existing = rec.organizerId ? db.organizers.find((o) => o.organizerId === rec.organizerId) : null;
        const now = nowFormatted();
        if (existing) {
          Object.assign(existing, {
            organizerName: String(rec.organizerName || existing.organizerName).trim(),
            organizerEmail: String(rec.organizerEmail || '').trim(),
            organizerMobile: String(rec.organizerMobile || '').trim(),
            organizerPin: String(rec.organizerPin || existing.organizerPin).trim(),
            eventName: String(rec.eventName || existing.eventName).trim(),
            eventSubtitle: String(rec.eventSubtitle || '').trim(),
            eventDate: String(rec.eventDate || '').trim(),
            eventTime: String(rec.eventTime || '').trim(),
            eventPlace: String(rec.eventPlace || '').trim(),
            status: String(rec.status || 'Active'),
            lastUpdated: now
          });
          existing.participantLink = buildShareUrl(baseUrl, existing.eventId, existing);
        } else {
          const n = db.organizers.length + 1;
          const organizerId = `ORG-${String(n).padStart(3, '0')}`;
          const eventId = `EVT-${String(n).padStart(3, '0')}`;
          const created = {
            organizerId,
            eventId,
            ownerUserId: '',
            organizerName: String(rec.organizerName || '').trim(),
            organizerEmail: String(rec.organizerEmail || '').trim(),
            organizerMobile: String(rec.organizerMobile || '').trim(),
            organizerPin: String(rec.organizerPin || '2026').trim(),
            eventName: String(rec.eventName || '').trim(),
            eventSubtitle: String(rec.eventSubtitle || '').trim(),
            eventDate: String(rec.eventDate || '').trim(),
            eventTime: String(rec.eventTime || '').trim(),
            eventPlace: String(rec.eventPlace || '').trim(),
            status: String(rec.status || 'Active'),
            lastUpdated: now,
            fields: cloneDefaultFields(),
            participantLink: ''
          };
          created.participantLink = buildShareUrl(baseUrl, eventId, created);
          db.organizers.push(created);
        }
        saveDb(db);
        return handleRpc('getPortalAdminData', [args[0]], baseUrl);
      }

      case 'deleteOrganizerRecord': {
        assertAdminPin(args[0]);
        if (db.organizers.length <= 1) throw new Error('At least one Organizer record must remain.');
        db.organizers = db.organizers.filter((o) => o.organizerId !== args[1]);
        saveDb(db);
        return handleRpc('getPortalAdminData', [args[0]], baseUrl);
      }

      case 'updateUserAccountStatus': {
        assertAdminPin(args[0]);
        const u = db.users.find((x) => x.userId === args[1]);
        if (!u) throw new Error('User not found.');
        const nextSt = args[2] === 'Disabled' ? 'Disabled' : 'Active';
        u.status = nextSt;
        appendLoginLog(db, 'Admin Action', u.userId, u.fullName, u.email, u.mobile, 'Success', `Account status set to ${nextSt} by Portal Admin`);
        saveDb(db);
        return handleRpc('getPortalAdminData', [args[0]], baseUrl);
      }

      case 'deleteUserAccount': {
        assertAdminPin(args[0]);
        const u = db.users.find((x) => x.userId === args[1]);
        if (!u) throw new Error('User not found.');
        db.users = db.users.filter((x) => x.userId !== args[1]);
        appendLoginLog(db, 'Admin Action', u.userId, u.fullName, u.email, u.mobile, 'Success', 'User account deleted by Portal Admin');
        saveDb(db);
        return handleRpc('getPortalAdminData', [args[0]], baseUrl);
      }

      default:
        throw new Error('Unknown server function: ' + fn);
    }
  }

  /* ============================================================
   * CSV Export Helpers for Sheet Buttons in Static Host Mode
   * ============================================================ */
  function downloadCsv(filename, headers, rows) {
    const esc = (v) => {
      const s = String(v == null ? '' : v);
      return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
    };
    const csv = [headers.map(esc).join(',')]
      .concat(rows.map((r) => r.map(esc).join(',')))
      .join('\r\n');
    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    setTimeout(() => URL.revokeObjectURL(url), 5000);
  }

  function wireStaticExportLinks() {
    const openSheet = document.getElementById('openSheetLink');
    if (openSheet) {
      openSheet.removeAttribute('target');
      openSheet.href = '#export-csv';
      openSheet.innerHTML = 'Export CSV &#8595;';
      openSheet.addEventListener('click', (e) => {
        e.preventDefault();
        const db = ensureDb();
        const hdr = document.getElementById('eventHeaderEl');
        const eid = (hdr && hdr.dataset.eventId) || '';
        const rec = getEventRecordById(db, eid) || getActiveOrganizerRecord(db);
        const fields = getFieldsForEvent(rec);
        const list = eid ? db.participants.filter((p) => p.eventId === eid) : db.participants;
        const headers = ['Sr. No.', 'Timestamp', 'Event ID', 'Acknowledgement Number'].concat(fields.map((f) => f.label)).concat(['Status', 'Check-In Time']);
        const rows = list.map((p) => [resolveParticipantSerial(db, p), p.timestamp, p.eventId, p.ackNo].concat(fields.map((f) => (p.values && p.values[f.id]) || '')).concat([p.status, p.checkInTime || '']));
        downloadCsv(`${eid || 'event'}-participants.csv`, headers, rows);
      });
    }

    const adminUserLink = document.getElementById('adminUserSheetLink');
    if (adminUserLink) {
      adminUserLink.removeAttribute('target');
      adminUserLink.href = '#export-users-csv';
      adminUserLink.innerHTML = 'Export Users CSV &#8595;';
      adminUserLink.addEventListener('click', (e) => {
        e.preventDefault();
        const db = ensureDb();
        downloadCsv(
          'user-login-data.csv',
          ['User ID', 'Full Name', 'Email', 'Mobile', 'Status', 'Login Count', 'Created At', 'Last Login'],
          db.users.map((u) => [u.userId, u.fullName, u.email, u.mobile, u.status, u.loginCount, u.createdAt, u.lastLogin])
        );
      });
    }

    const adminOrgLink = document.getElementById('adminOrgSheetLink');
    if (adminOrgLink) {
      adminOrgLink.removeAttribute('target');
      adminOrgLink.href = '#export-organizers-csv';
      adminOrgLink.innerHTML = 'Export Organizers CSV &#8595;';
      adminOrgLink.addEventListener('click', (e) => {
        e.preventDefault();
        const db = ensureDb();
        downloadCsv(
          'organizer-details.csv',
          ['Organizer ID', 'Event ID', 'Organizer Name', 'Email', 'Mobile', 'Event Name', 'Date', 'Time', 'Place', 'Status'],
          db.organizers.map((o) => [o.organizerId, o.eventId, o.organizerName, o.organizerEmail, o.organizerMobile, o.eventName, o.eventDate, o.eventTime, o.eventPlace, o.status])
        );
      });
    }

    const adminPartLink = document.getElementById('adminPartSheetLink');
    if (adminPartLink) {
      adminPartLink.removeAttribute('target');
      adminPartLink.href = '#export-participants-csv';
      adminPartLink.innerHTML = 'Export Participants CSV &#8595;';
      adminPartLink.addEventListener('click', (e) => {
        e.preventDefault();
        const db = ensureDb();
        downloadCsv(
          'all-event-registrations.csv',
          ['Sr. No.', 'Timestamp', 'Event ID', 'Acknowledgement Number', 'Name', 'Mobile', 'Status', 'Check-In Time'],
          db.participants.map((p) => [resolveParticipantSerial(db, p), p.timestamp, p.eventId, p.ackNo, (p.values && p.values.name) || '', (p.values && p.values.mobile) || '', p.status, p.checkInTime || ''])
        );
      });
    }
  }

  /* ============================================================
   * Bootstrap DOM Data Attributes & google.script.run Proxy
   * ============================================================ */
  function bootstrapDomAttributes() {
    const params = new URLSearchParams(window.location.search || '');
    const requestedEventId = (params.get('event') || '').trim();
    const encodedMeta = (params.get('e') || '').trim();
    const requestedMode = (params.get('mode') || params.get('role') || '').trim().toLowerCase();

    const liveApiUrl = getLiveApiUrl();
    const hasEncodedMeta = Boolean(requestedEventId && encodedMeta);
    // Avoid synchronous SHA-256 + 4.4KB demo-DB localStorage creation when Live Sync API is active
    const db = (!liveApiUrl || hasEncodedMeta) ? ensureDb() : null;
    if (hasEncodedMeta && db) {
      hydrateEventFromUrlParam(db, requestedEventId, encodedMeta);
    }

    const directParticipantMode = Boolean(requestedEventId && ['participant', 'register', 'p'].includes(requestedMode));
    const directCheckInMode = Boolean(requestedEventId && ['checkin', 'check-in', 'scanner'].includes(requestedMode));

    const baseUrl = getBaseUrl();
    const hdr = document.getElementById('eventHeaderEl');

    const BOOTSTRAP_CACHE_PREFIX = 'pds_portal_bs_v1_';
    const bsCacheKey = BOOTSTRAP_CACHE_PREFIX + (requestedEventId || 'default').toLowerCase();

    let cachedLiveData = null;
    if (liveApiUrl && requestedEventId) {
      try {
        const cachedRaw = localStorage.getItem(bsCacheKey);
        if (cachedRaw) {
          const cachedObj = JSON.parse(cachedRaw);
          const d = cachedObj && cachedObj.data;
          const cachedId = d && d.activeEventId ? String(d.activeEventId).trim().toUpperCase() : '';
          if (d && d.ok && (!cachedId || cachedId === requestedEventId.toUpperCase())) {
            cachedLiveData = d;
          }
        }
      } catch (_) {}
    }

    // Never flash the fallback demo event (EVT-001) on live ?event=EVT-xxx links before the real event loads
    const needsLiveWait = Boolean(liveApiUrl && requestedEventId && !cachedLiveData && !hasEncodedMeta);

    const eventRec = db
      ? (requestedEventId
        ? (getEventRecordById(db, requestedEventId) || (liveApiUrl ? null : getActiveOrganizerRecord(db)))
        : getActiveOrganizerRecord(db))
      : null;
    const settings = eventRec ? recToSettings(eventRec) : {
      eventName: '', eventSubtitle: '', organizerName: '', eventDate: '', eventTime: '', eventPlace: '',
      eventLogo: '', eventTheme: 'navy', eventPassBg: '', regStartDate: '', regEndDate: '', eventPassAnim: 'classic'
    };
    const fields = eventRec ? getFieldsForEvent(eventRec) : [];
    const frozen = eventRec ? isEventElapsed(settings.eventDate) : false;
    const activeEventId = requestedEventId || (eventRec ? eventRec.eventId : 'EVT-001');

    if (hdr) {
      hdr.dataset.eventLoading = needsLiveWait ? 'true' : 'false';
      hdr.dataset.eventName = needsLiveWait ? '' : settings.eventName;
      hdr.dataset.eventSubtitle = needsLiveWait ? '' : settings.eventSubtitle;
      hdr.dataset.organizer = needsLiveWait ? '' : settings.organizerName;
      hdr.dataset.date = needsLiveWait ? '' : settings.eventDate;
      hdr.dataset.time = needsLiveWait ? '' : settings.eventTime;
      hdr.dataset.place = needsLiveWait ? '' : settings.eventPlace;
      hdr.dataset.logo = needsLiveWait ? '' : (settings.eventLogo || '');
      hdr.dataset.theme = needsLiveWait ? 'navy' : (settings.eventTheme || 'navy');
      hdr.dataset.passBg = needsLiveWait ? '' : (settings.eventPassBg || '');
      hdr.dataset.regStart = needsLiveWait ? '' : (settings.regStartDate || '');
      hdr.dataset.regEnd = needsLiveWait ? '' : (settings.regEndDate || '');
      hdr.dataset.passAnim = needsLiveWait ? 'classic' : sanitizeEventPassAnim(settings.eventPassAnim);
      hdr.dataset.frozen = frozen ? 'true' : 'false';
      hdr.dataset.eventId = activeEventId;
      hdr.dataset.requestedEvent = requestedEventId;
      hdr.dataset.directParticipant = directParticipantMode ? 'true' : 'false';
      hdr.dataset.directCheckin = directCheckInMode ? 'true' : 'false';
      hdr.dataset.webappUrl = baseUrl;
      hdr.dataset.fields = JSON.stringify(needsLiveWait ? [] : fields);
      hdr.dataset.nextSerial = liveApiUrl ? '1' : String(db ? getNextEventSerialNumber(db, activeEventId) : 1);
    }

    if (!liveApiUrl) {
      wireStaticExportLinks();
    }
    wireAdminApiConnectCard(liveApiUrl);

    if (cachedLiveData && hdr) {
      const d = cachedLiveData;
      const s = d.settings || {};
      window.__CACHED_EVENT_SETTINGS = s;
      hdr.dataset.eventLoading = 'false';
      if (s.eventName != null) hdr.dataset.eventName = s.eventName;
      if (s.eventSubtitle != null) hdr.dataset.eventSubtitle = s.eventSubtitle;
      if (s.organizerName != null) hdr.dataset.organizer = s.organizerName;
      if (s.eventDate != null) hdr.dataset.date = s.eventDate;
      if (s.eventTime != null) hdr.dataset.time = s.eventTime;
      if (s.eventPlace != null) hdr.dataset.place = s.eventPlace;
      if (s.eventLogo != null) hdr.dataset.logo = s.eventLogo;
      if (s.eventTheme != null) hdr.dataset.theme = s.eventTheme;
      if (s.eventPassBg != null) hdr.dataset.passBg = s.eventPassBg;
      if (s.regStartDate != null) hdr.dataset.regStart = s.regStartDate;
      if (s.regEndDate != null) hdr.dataset.regEnd = s.regEndDate;
      if (s.eventPassAnim != null) hdr.dataset.passAnim = sanitizeEventPassAnim(s.eventPassAnim);
      if (s.enableCertificate != null) hdr.dataset.enableCert = s.enableCertificate === false ? 'false' : 'true';
      if (typeof d.isFrozen === 'boolean') hdr.dataset.frozen = d.isFrozen ? 'true' : 'false';
      if (d.activeEventId) hdr.dataset.eventId = d.activeEventId;
      if (Array.isArray(d.fields) && d.fields.length) hdr.dataset.fields = JSON.stringify(d.fields);
      if (d.nextSerialNumber != null) hdr.dataset.nextSerial = String(d.nextSerialNumber);
    }

    if (liveApiUrl && typeof fetch === 'function') {
      if (requestedEventId) {
        // Adopt the parallel early prefetch started in <head> (saves ~400-600ms of HTML-parse waterfall latency)
        const earlyPromise = (
          window.__EARLY_BS_PROMISE &&
          String(window.__EARLY_BS_EVENT || '').toUpperCase() === requestedEventId.toUpperCase() &&
          String(window.__EARLY_BS_URL || '') === liveApiUrl
        ) ? window.__EARLY_BS_PROMISE : null;
        window.__EARLY_BS_PROMISE = null;

        const bsPromise = earlyPromise
          ? earlyPromise.then(function (data) {
              if (data && data.ok) {
                putMemReadCache(liveApiUrl + '::getPortalBootstrap::' + JSON.stringify([requestedEventId, { lite: true }]), data);
                return data;
              }
              return invokeLiveAppsScript(liveApiUrl, 'getPortalBootstrap', [requestedEventId, { lite: true }]);
            }).catch(function () {
              return invokeLiveAppsScript(liveApiUrl, 'getPortalBootstrap', [requestedEventId, { lite: true }]);
            })
          : invokeLiveAppsScript(liveApiUrl, 'getPortalBootstrap', [requestedEventId, { lite: true }]);

        bsPromise
          .then(function (data) {
            if (hdr) hdr.dataset.eventLoading = 'false';
            saveBootstrapCacheSafe(bsCacheKey, data);
            const deliver = function () {
              if (typeof window.__syncLiveBootstrap === 'function') {
                window.__syncLiveBootstrap(data);
              } else {
                setTimeout(deliver, 20);
              }
            };
            deliver();
          })
          .catch(function (err) {
            if (hdr) hdr.dataset.eventLoading = 'false';
            const deliverErr = function () {
              if (typeof window.__syncLiveBootstrapError === 'function') {
                window.__syncLiveBootstrapError(err);
              }
            };
            deliverErr();
          });
      } else {
        // Root Welcome page: gently pre-warm backend during idle time without keepalive redirect stall
        const runPrewarm = function () {
          try {
            const ctrl = typeof AbortController !== 'undefined' ? new AbortController() : null;
            const tid = ctrl ? setTimeout(function () { try { ctrl.abort(); } catch (_) {} }, 5000) : null;
            fetch(liveApiUrl + '?api=ping', {
              method: 'GET',
              mode: 'cors',
              redirect: 'follow',
              signal: ctrl ? ctrl.signal : undefined
            }).then(function (r) {
              if (tid) clearTimeout(tid);
              return r.text().catch(function () {});
            }).catch(function () {
              if (tid) clearTimeout(tid);
            });
          } catch (_) {}
        };
        if (typeof window.requestIdleCallback === 'function') {
          window.requestIdleCallback(runPrewarm, { timeout: 2200 });
        } else {
          setTimeout(runPrewarm, 1200);
        }
      }
    }
  }

  function saveBootstrapCacheSafe(key, data) {
    if (typeof localStorage === 'undefined' || !key || !data) return;
    // Keep bootstrap localStorage lean (<25KB) by storing heavy certBg/certSignImg in their own lazy cache key
    let slimData = data;
    try {
      if (data && data.settings && (data.settings.certBg || data.settings.certSignImg)) {
        const evKey = 'pds_portal_cert_v1_' + String(data.activeEventId || 'default').toLowerCase();
        try {
          localStorage.setItem(evKey, JSON.stringify({
            ts: Date.now(),
            certBg: data.settings.certBg || '',
            certSignImg: data.settings.certSignImg || ''
          }));
        } catch (_) {}
        slimData = Object.assign({}, data, {
          settings: Object.assign({}, data.settings, {
            certBg: '',
            certSignImg: '',
            hasCertBg: Boolean(data.settings.certBg || data.settings.hasCertBg),
            hasCertSignImg: Boolean(data.settings.certSignImg || data.settings.hasCertSignImg)
          })
        });
      }
    } catch (_) {}
    const payload = JSON.stringify({ ts: Date.now(), data: slimData });
    try {
      localStorage.setItem(key, payload);
    } catch (_) {
      // QuotaExceeded on mobile Safari/Chrome: evict older event bootstrap caches and retry once
      try {
        for (let i = localStorage.length - 1; i >= 0; i--) {
          const k = localStorage.key(i);
          if (k && (k.indexOf('pds_portal_bs_v1_') === 0 || k.indexOf('pds_portal_cert_v1_') === 0) && k !== key) {
            localStorage.removeItem(k);
          }
        }
        localStorage.setItem(key, payload);
      } catch (__) {}
    }
  }

  const READ_ONLY_RPC_FNS = {
    getPortalBootstrap: true,
    getEventCertificateAssets: true,
    getUserWorkspace: true,
    getUserEventDashboard: true,
    getOrganizerDashboard: true,
    getPortalAdminData: true,
    lookupParticipantPass: true
  };
  const IN_FLIGHT_READ_RPCS = {};
  const MEM_READ_CACHE = {};
  const MEM_READ_TTL_MS = 60000;
  const MEM_READ_MAX_ENTRIES = 40;

  function putMemReadCache(key, data) {
    const keys = Object.keys(MEM_READ_CACHE);
    if (keys.length >= MEM_READ_MAX_ENTRIES) {
      let oldestKey = keys[0];
      let oldestTs = MEM_READ_CACHE[oldestKey] ? MEM_READ_CACHE[oldestKey].ts : Infinity;
      for (let i = 1; i < keys.length; i++) {
        const ts = MEM_READ_CACHE[keys[i]] ? MEM_READ_CACHE[keys[i]].ts : 0;
        if (ts < oldestTs) {
          oldestTs = ts;
          oldestKey = keys[i];
        }
      }
      delete MEM_READ_CACHE[oldestKey];
    }
    MEM_READ_CACHE[key] = { ts: Date.now(), data: data };
  }

  function clearMemReadCache() {
    Object.keys(MEM_READ_CACHE).forEach(function (k) { delete MEM_READ_CACHE[k]; });
    try {
      if (typeof localStorage !== 'undefined') {
        for (let i = localStorage.length - 1; i >= 0; i--) {
          const k = localStorage.key(i);
          if (k && (k.indexOf('pds_swr_v1_') === 0 || k.indexOf('pds_portal_bs_v1_') === 0 || k.indexOf('pds_portal_cert_v1_') === 0)) {
            localStorage.removeItem(k);
          }
        }
      }
    } catch (_) {}
    try {
      if (typeof sessionStorage !== 'undefined') {
        for (let i = sessionStorage.length - 1; i >= 0; i--) {
          const k = sessionStorage.key(i);
          if (k && k.indexOf('pds_swr_v1_') === 0) {
            sessionStorage.removeItem(k);
          }
        }
      }
    } catch (_) {}
  }

  function invokeLiveAppsScript(apiUrl, fnName, args) {
    const safeArgs = Array.isArray(args) ? args : [];
    const isReadOnly = Boolean(READ_ONLY_RPC_FNS[fnName]);
    const dedupeKey = isReadOnly
      ? (apiUrl + '::' + fnName + '::' + JSON.stringify(safeArgs))
      : '';

    if (!isReadOnly) {
      clearMemReadCache();
    } else if (dedupeKey) {
      const cached = MEM_READ_CACHE[dedupeKey];
      if (cached && (Date.now() - cached.ts) < MEM_READ_TTL_MS) {
        return Promise.resolve(cached.data);
      }
      if (IN_FLIGHT_READ_RPCS[dedupeKey]) {
        return IN_FLIGHT_READ_RPCS[dedupeKey];
      }
    }

    const reqTimeoutMs = isReadOnly ? 30000 : 45000;

    function executeOnce(attempt) {
      const controller = typeof AbortController !== 'undefined' ? new AbortController() : null;
      const timeoutId = controller ? setTimeout(function () { controller.abort(); }, reqTimeoutMs) : null;
      const opts = {
        method: 'POST',
        mode: 'cors',
        redirect: 'follow',
        headers: { 'Content-Type': 'text/plain;charset=utf-8' },
        body: JSON.stringify({
          fn: fnName,
          args: safeArgs,
          originUrl: getBaseUrl()
        })
      };
      if (controller) opts.signal = controller.signal;

      return fetch(apiUrl, opts)
        .then(function (resp) {
          if (timeoutId) clearTimeout(timeoutId);
          if (!resp.ok) {
            const err = new Error('Server returned HTTP ' + resp.status);
            err.httpStatus = resp.status;
            throw err;
          }
          return resp.text();
        })
        .then(function (text) {
          let parsed;
          try {
            parsed = JSON.parse(text);
          } catch (_) {
            throw new Error('Unexpected server response. Please try again.');
          }
          if (parsed && parsed.ok) {
            const res = parsed.result;
            if (isReadOnly && dedupeKey) {
              putMemReadCache(dedupeKey, res);
            }
            return res;
          }
          let rawErr = (parsed && parsed.error) || 'Server error. Please try again.';
          if (/Unknown or unauthorized API function/i.test(rawErr)) {
            rawErr = 'This action is temporarily unavailable. Please refresh the page and try again.';
          }
          const appErr = new Error(rawErr);
          appErr.isAppError = true;
          throw appErr;
        })
        .catch(function (err) {
          if (timeoutId) clearTimeout(timeoutId);
          const canRetry = isReadOnly && attempt === 0 && !(err && err.isAppError) &&
            (!(err && err.httpStatus) || err.httpStatus >= 500 || err.httpStatus === 429);
          if (canRetry) {
            return new Promise(function (res) { setTimeout(res, 400); }).then(function () {
              return executeOnce(1);
            });
          }
          if (err && err.name === 'AbortError') {
            throw new Error('Request timed out on slow connection. Please try again.');
          }
          throw err;
        });
    }

    const reqPromise = executeOnce(0);
    if (dedupeKey) {
      IN_FLIGHT_READ_RPCS[dedupeKey] = reqPromise;
      const cleanup = function () { delete IN_FLIGHT_READ_RPCS[dedupeKey]; };
      reqPromise.then(cleanup, cleanup);
    }
    return reqPromise;
  }

  function wireAdminApiConnectCard(currentUrl) {
    const card = document.getElementById('adminApiConnectCard');
    if (!card) return;
    card.style.display = 'block';

    const badge = document.getElementById('adminApiStatusBadge');
    const input = document.getElementById('adminGasApiInput');
    const alertBox = document.getElementById('adminApiAlert');
    const connectBtn = document.getElementById('adminGasConnectBtn');
    const resetBtn = document.getElementById('adminGasResetBtn');

    if (input && currentUrl) input.value = currentUrl;
    if (badge) {
      if (currentUrl) {
        badge.className = 'status-badge checked';
        badge.textContent = 'Connected (Live Sync)';
      } else {
        badge.className = 'status-badge pending';
        badge.textContent = 'Local Mode';
      }
    }

    function showApiAlert(msg, kind) {
      if (!alertBox) return;
      if (!msg) {
        alertBox.textContent = '';
        alertBox.className = 'alert-banner';
        return;
      }
      alertBox.textContent = msg;
      alertBox.className = 'alert-banner visible' + (kind === 'success' ? ' success' : kind === 'warn' ? ' warn' : '');
    }

    if (connectBtn) {
      connectBtn.addEventListener('click', function () {
        const raw = input ? input.value.trim() : '';
        const clean = normalizeGasApiUrl(raw);
        if (!clean) {
          showApiAlert('Please enter a valid live sync endpoint URL.');
          return;
        }
        connectBtn.disabled = true;
        connectBtn.textContent = 'Testing Connection...';
        showApiAlert('Testing live sync connection...', 'warn');

        invokeLiveAppsScript(clean, 'getPortalBootstrap', [''])
          .then(function (data) {
            try { localStorage.setItem(API_URL_STORAGE_KEY, clean); } catch (_) {}
            showApiAlert('Connected to live sync (' + (data && data.activeEventId ? data.activeEventId : 'OK') + ')! Reloading portal...', 'success');
            setTimeout(function () { window.location.reload(); }, 900);
          })
          .catch(function (err) {
            connectBtn.disabled = false;
            connectBtn.textContent = 'Test & Connect Live Sync';
            showApiAlert((err && err.message) ? err.message : 'Could not connect to live sync endpoint.');
          });
      });
    }

    if (resetBtn) {
      resetBtn.addEventListener('click', function () {
        try { localStorage.removeItem(API_URL_STORAGE_KEY); } catch (_) {}
        window.location.reload();
      });
    }
  }

  function createRunner(onSuccess, onFailure) {
    return new Proxy({}, {
      get: function (_, prop) {
        if (prop === 'withSuccessHandler') {
          return function (fn) { return createRunner(fn, onFailure); };
        }
        if (prop === 'withFailureHandler') {
          return function (fn) { return createRunner(onSuccess, fn); };
        }
        return function () {
          const args = Array.prototype.slice.call(arguments);
          const fnName = String(prop);
          const liveApiUrl = getLiveApiUrl();

          if (liveApiUrl && typeof fetch === 'function') {
            invokeLiveAppsScript(liveApiUrl, fnName, args)
              .then(function (result) {
                if (typeof onSuccess === 'function') onSuccess(result);
              })
              .catch(function (err) {
                if (typeof onFailure === 'function') onFailure(err instanceof Error ? err : new Error(String(err)));
              });
            return;
          }

          setTimeout(function () {
            try {
              const result = handleRpc(fnName, args, getBaseUrl());
              if (typeof onSuccess === 'function') onSuccess(result);
            } catch (err) {
              if (typeof onFailure === 'function') onFailure(err instanceof Error ? err : new Error(String(err)));
            }
          }, 15);
        };
      }
    });
  }

  window.google = window.google || {};
  window.google.script = window.google.script || {};
  Object.defineProperty(window.google.script, 'run', {
    configurable: true,
    get: function () { return createRunner(null, null); }
  });

  window.resetPortalData = function () {
    try { localStorage.removeItem(STORAGE_KEY); } catch (_) {}
    window.location.reload();
  };

  bootstrapDomAttributes();
})();
