import { api, ApiError } from './api.js?v=22';
import {
  customGroupId,
  normalizeGroups,
  resolveGroup,
  resolveRecentKeys,
  safeHexColor,
  createGroupIcon,
  createGroupBadge,
} from './groups.js?v=22';

/* ------------------------------------------------------------------ *
 * Constants & helpers
 * ------------------------------------------------------------------ */

const COLORS = ['default', 'amber', 'emerald', 'sky', 'rose', 'violet'];
const COLOR_LABELS = {
  default: 'Без цвета',
  amber: 'Янтарный',
  emerald: 'Изумрудный',
  sky: 'Голубой',
  rose: 'Розовый',
  violet: 'Фиолетовый',
};
const PERM_LABELS = { read: 'Только чтение', write: 'Чтение и изменение' };
const SAVE_DELAY = 450;
const SEARCH_DELAY = 250;
const RETRY_DELAY = 5000;
const POLL_INTERVAL = 10000;
const DRAFT_MAX_AGE_MS = 7 * 24 * 60 * 60 * 1000;
const DRAFT_MAX_CHARS = 260000;
const TAB_ID = (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function')
  ? crypto.randomUUID()
  : `${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 10)}`;
const USERNAME_RE = /^[A-Za-z0-9][A-Za-z0-9_.-]{2,31}$/;
const ITEM_TEXT_MAX = 300;
const ITEM_QTY_MAX = 64;
const GROUP_NAME_MAX = 48;
const CONTENT_MAX = 100000;
const NOTES_PAGE_LIMIT = 100;
const MAX_QTY_INT = 1000000000n;
const QTY_RE = /^\s*(\d+(?:[.,]\d+)?)(\s*)(.*?)\s*$/;
const SIGNED_QTY_RE = /^\s*([+-]?\d+(?:[.,]\d+)?)(\s*)(.*?)\s*$/;
const UNIT_RE = /^[A-Za-zА-Яа-яЁё%°][A-Za-zА-Яа-яЁё0-9\s._/-]*$/;
const PACK_EXPR_RE = /^[xXхХ]\s*\d/;
const SCI_EXPR_RE = /^[eE][+-]?\d/;
const DEC_ONE = { val: 1n, scale: 0 };
const DEC_MAX = { val: MAX_QTY_INT, scale: 0 };
const PASSWORD_MIN = 8;
const PASSWORD_MAX = 128;
const PASSWORD_MAX_BYTES = 512;
const THEME_KEY = 'notes-theme';

const $ = (id) => document.getElementById(id);

/**
 * Safe DOM builder. User data only ever goes through textContent,
 * text nodes, .value or setAttribute — never innerHTML.
 */
function el(tag, props = {}, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(props)) {
    if (value === null || value === undefined || value === false) continue;
    if (key === 'className') node.className = value;
    else if (key === 'text') node.textContent = value;
    else if (key === 'value') node.value = value;
    else if (key === 'dataset') Object.assign(node.dataset, value);
    else if (key.startsWith('on') && typeof value === 'function') node.addEventListener(key.slice(2), value);
    else node.setAttribute(key, value === true ? '' : String(value));
  }
  for (const child of children.flat()) {
    if (child === null || child === undefined || child === false) continue;
    node.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
  return node;
}

function safeColor(color) {
  return COLORS.includes(color) ? color : 'default';
}

function plural(n, one, few, many) {
  const mod10 = n % 10;
  const mod100 = n % 100;
  if (mod10 === 1 && mod100 !== 11) return one;
  if (mod10 >= 2 && mod10 <= 4 && (mod100 < 12 || mod100 > 14)) return few;
  return many;
}

function parseDate(value) {
  if (!value) return null;
  let str = String(value);
  // SQLite style "YYYY-MM-DD HH:MM:SS" is UTC without a zone marker.
  if (/^\d{4}-\d{2}-\d{2} \d{2}:\d{2}(:\d{2}(\.\d+)?)?$/.test(str)) str = `${str.replace(' ', 'T')}Z`;
  const d = new Date(str);
  return Number.isNaN(d.getTime()) ? null : d;
}

const timeFmt = new Intl.DateTimeFormat('ru-RU', { hour: '2-digit', minute: '2-digit' });
const dayFmt = new Intl.DateTimeFormat('ru-RU', { day: 'numeric', month: 'short' });
const fullFmt = new Intl.DateTimeFormat('ru-RU', { day: '2-digit', month: '2-digit', year: 'numeric' });
const longFmt = new Intl.DateTimeFormat('ru-RU', { dateStyle: 'long', timeStyle: 'short' });

function formatWhen(value) {
  const d = parseDate(value);
  if (!d) return '';
  const now = new Date();
  const diffSec = (now.getTime() - d.getTime()) / 1000;
  if (diffSec < 45 && diffSec > -60) return 'только что';
  if (diffSec >= 45 && diffSec < 3600) return `${Math.max(1, Math.floor(diffSec / 60))} мин назад`;
  const startOfToday = new Date(now.getFullYear(), now.getMonth(), now.getDate()).getTime();
  const t = d.getTime();
  if (t >= startOfToday) return `сегодня, ${timeFmt.format(d)}`;
  if (t >= startOfToday - 86400000) return `вчера, ${timeFmt.format(d)}`;
  if (d.getFullYear() === now.getFullYear()) return dayFmt.format(d);
  return fullFmt.format(d);
}

function formatLong(value) {
  const d = parseDate(value);
  return d ? longFmt.format(d) : '';
}

function sameUser(a, b) {
  return String(a).toLowerCase() === String(b).toLowerCase();
}

/* Exact BigInt decimal quantity math (mirrors server/quantities.py). */
function normUnit(unit) {
  return String(unit || '').toLowerCase().trim().replace(/\.+$/, '').trim().replace(/\s+/g, ' ');
}

function parseDecimalStr(numStr) {
  const s = numStr.replace(',', '.');
  const dot = s.indexOf('.');
  const intPart = dot >= 0 ? s.slice(0, dot) : s;
  const fracPart = (dot >= 0 ? s.slice(dot + 1) : '').replace(/0+$/, '');
  return { val: BigInt((intPart || '0') + fracPart), scale: fracPart.length };
}

function pow10(n) {
  return 10n ** BigInt(n);
}

function decCompare(a, b) {
  const scale = Math.max(a.scale, b.scale);
  const av = a.val * pow10(scale - a.scale);
  const bv = b.val * pow10(scale - b.scale);
  return av < bv ? -1 : av > bv ? 1 : 0;
}

function decAdd(a, b) {
  const scale = Math.max(a.scale, b.scale);
  return { val: a.val * pow10(scale - a.scale) + b.val * pow10(scale - b.scale), scale };
}

function decSub(a, b) {
  const scale = Math.max(a.scale, b.scale);
  return { val: a.val * pow10(scale - a.scale) - b.val * pow10(scale - b.scale), scale };
}

function formatDecimal(dec, comma = false) {
  const neg = dec.val < 0n;
  const abs = neg ? -dec.val : dec.val;
  let s;
  if (dec.scale === 0) {
    s = abs.toString();
  } else {
    const raw = abs.toString().padStart(dec.scale + 1, '0');
    const intPart = raw.slice(0, raw.length - dec.scale);
    const fracPart = raw.slice(raw.length - dec.scale).replace(/0+$/, '');
    s = fracPart ? `${intPart}.${fracPart}` : intPart;
  }
  if (comma && s.includes('.')) s = s.replace('.', ',');
  return neg ? `-${s}` : s;
}

function formatQty(dec, unit = '', { comma = false, sep = ' ' } = {}) {
  const numS = formatDecimal(dec, comma);
  return unit ? `${numS}${sep}${unit}` : numS;
}

function parseQty(raw) {
  if (typeof raw !== 'string') return null;
  const m = QTY_RE.exec(raw);
  if (!m) return null;
  const [, numStr, rawSep, unit] = m;
  if (unit) {
    if (PACK_EXPR_RE.test(unit) || (!rawSep && SCI_EXPR_RE.test(unit)) || !UNIT_RE.test(unit)) return null;
  }
  const num = parseDecimalStr(numStr);
  if (num.val <= 0n || decCompare(num, DEC_MAX) > 0) return null;
  const sep = unit ? (rawSep ? ' ' : '') : '';
  return { num, unit, comma: numStr.includes(','), sep };
}

function classifyNonPositiveQty(raw) {
  if (typeof raw !== 'string') return null;
  const m = SIGNED_QTY_RE.exec(raw);
  if (!m) return null;
  const [, numStr, rawSep, unit] = m;
  if (unit) {
    if (PACK_EXPR_RE.test(unit) || (!rawSep && SCI_EXPR_RE.test(unit)) || !UNIT_RE.test(unit)) return null;
  }
  const neg = numStr.startsWith('-');
  const num = parseDecimalStr(numStr.replace(/^[+-]/, ''));
  if (num.val === 0n) return 'zero';
  return neg ? 'negative' : null;
}

function isNonPositiveNumeric(raw) {
  return classifyNonPositiveQty(raw) !== null;
}

function isPartialTransfer(item, status, newQty) {
  if (item.status !== 'to_buy' || status !== 'bought' || typeof newQty !== 'string') return false;
  const origQ = parseQty(item.quantity || '');
  const nextQ = parseQty(newQty);
  if (!origQ || !nextQ) return false;
  const compat = nextQ.unit === '' || normUnit(nextQ.unit) === normUnit(origQ.unit);
  return compat && decCompare(nextQ.num, origQ.num) < 0;
}

/** 401 that means "no valid session" (not a wrong current password). */
function isUnauthorized(err) {
  return err instanceof ApiError && err.status === 401 && err.code !== 'INVALID_CREDENTIALS';
}

function isPasswordChangeRequired(err) {
  return err instanceof ApiError && err.status === 403 && err.code === 'PASSWORD_CHANGE_REQUIRED';
}

function isForbidden(err) {
  return err instanceof ApiError && err.status === 403 && !isPasswordChangeRequired(err) && err.code !== 'CSRF_ERROR';
}

function isNotFound(err) {
  return err instanceof ApiError && err.status === 404;
}

function isVersionConflict(err) {
  return err instanceof ApiError && err.status === 409 && err.code === 'VERSION_CONFLICT';
}

function isTransient(err) {
  return err instanceof ApiError && (err.status === 0 || err.status === 429 || err.status >= 500);
}

/* ------------------------------------------------------------------ *
 * DOM references
 * ------------------------------------------------------------------ */

const dom = {
  boot: $('boot'),
  bootMessage: $('boot-message'),
  bootRetry: $('boot-retry'),

  auth: $('auth'),
  authNotice: $('auth-notice'),
  authForm: $('auth-form'),
  authUser: $('auth-username'),
  authPass: $('auth-password'),
  authError: $('auth-error'),
  authSubmit: $('auth-submit'),

  pwchange: $('pwchange'),
  pwchangeUser: $('pwchange-user'),
  pwchangeForm: $('pwchange-form'),
  pwchangeLogout: $('pwchange-logout'),

  app: $('app'),
  userAvatar: $('user-avatar'),
  userName: $('user-name'),
  themeToggles: Array.from(document.querySelectorAll('[data-theme-toggle]')),
  changePwBtn: $('change-pw-btn'),
  logoutBtn: $('logout-btn'),
  newText: $('new-text'),
  newShopping: $('new-shopping'),
  emptyNewText: $('empty-new-text'),
  emptyNewShopping: $('empty-new-shopping'),
  search: $('search'),
  scopes: Array.from(document.querySelectorAll('[data-scope]')),
  filters: Array.from(document.querySelectorAll('[data-filter]')),
  listStatus: $('list-status'),
  noteList: $('note-list'),
  loadMore: $('load-more'),

  emptyState: $('empty-state'),
  editorLoading: $('editor-loading'),
  editor: $('editor'),
  backBtn: $('back-btn'),
  typeChip: $('editor-type'),
  ownerPill: $('owner-pill'),
  saveStatus: $('save-status'),
  saveRetry: $('save-retry'),
  palette: $('palette'),
  shareBtn: $('share-btn'),
  pinBtn: $('pin-btn'),
  deleteBtn: $('delete-btn'),
  titleInput: $('title-input'),
  editorMeta: $('editor-meta'),
  conflictBanner: $('conflict-banner'),
  conflictText: $('conflict-text'),
  conflictKeep: $('conflict-keep'),
  conflictLoad: $('conflict-load'),

  textView: $('text-view'),
  contentInput: $('content-input'),
  counter: $('counter'),

  shoppingView: $('shopping-view'),
  groupFilterBar: $('group-filter-bar'),
  filterAllBtn: $('filter-all-btn'),
  filterRecentGroups: $('filter-recent-groups'),
  filterMoreBtn: $('filter-more-btn'),
  countToBuy: $('count-tobuy'),
  countBought: $('count-bought'),
  allBought: $('all-bought'),
  addForm: $('add-form'),
  addText: $('add-text'),
  addQty: $('add-qty'),
  addGroupBtn: $('add-group-btn'),
  addRecentGroups: $('add-recent-groups'),
  addError: $('add-error'),
  listToBuy: $('list-tobuy'),
  listBought: $('list-bought'),
  emptyToBuy: $('empty-tobuy'),
  emptyBought: $('empty-bought'),
  boughtActions: $('bought-actions'),
  restoreAll: $('restore-all'),
  clearBought: $('clear-bought'),

  addGroupMenu: $('add-group-menu'),
  addGroupList: $('add-group-list'),
  newGroupArea: $('new-group-area'),
  newGroupToggle: $('new-group-toggle'),
  newGroupForm: $('new-group-form'),
  newGroupName: $('new-group-name'),
  newGroupSubmit: $('new-group-submit'),
  newGroupError: $('new-group-error'),
  filterMoreMenu: $('filter-more-menu'),
  filterMoreList: $('filter-more-list'),

  dialog: $('confirm-dialog'),
  dialogTitle: $('confirm-title'),
  dialogMessage: $('confirm-message'),
  dialogOk: $('confirm-ok'),
  dialogCancel: $('confirm-cancel'),

  pwDialog: $('pw-dialog'),
  pwDialogForm: $('pw-dialog-form'),
  pwDialogCancel: $('pw-dialog-cancel'),

  shareDialog: $('share-dialog'),
  shareNoteTitle: $('share-note-title'),
  shareError: $('share-error'),
  shareForm: $('share-form'),
  shareUser: $('share-user'),
  sharePerm: $('share-perm'),
  shareSubmit: $('share-submit'),
  shareUserHint: $('share-user-hint'),
  contactForm: $('contact-form'),
  contactInput: $('contact-input'),
  contactSubmit: $('contact-submit'),
  contactChips: $('contact-chips'),
  shareList: $('share-list'),
  shareNone: $('share-none'),
  shareClose: $('share-close'),
  shareX: $('share-x'),

  transferDialog: $('transfer-qty-dialog'),
  tqtyForm: $('tqty-form'),
  tqtyItem: $('tqty-item'),
  tqtyOrig: $('tqty-orig'),
  tqtyDec: $('tqty-dec'),
  tqtyInput: $('tqty-input'),
  tqtyInc: $('tqty-inc'),
  tqtyHint: $('tqty-hint'),
  tqtyError: $('tqty-error'),
  tqtyCancel: $('tqty-cancel'),
  tqtyOk: $('tqty-ok'),

  toast: $('toast'),
};

const mobileMql = window.matchMedia('(max-width: 820px)');

/* ------------------------------------------------------------------ *
 * State
 * ------------------------------------------------------------------ */

const state = {
  user: null,
  sessionGen: 0,
  authBusy: false,

  notes: [],
  filter: 'all',
  scope: 'all',
  query: '',
  listSeq: 0,
  listAbort: null,
  listLoading: false,
  loadingMore: false,
  hasMore: false,
  totalNotes: 0,
  nextCursor: null,
  listError: '',
  searchTimer: null,

  activeId: null,
  note: null, // NoteDetail of the open note (local edits applied)
  openSeq: 0,
  navSeq: 0,
  creating: false,
  pollTimer: null,
  pollInFlight: false,
  pollAbort: null,

  // Autosave pipeline (always refers to the active note).
  pending: {},
  pendingNoteId: null,
  inFlightFields: {},
  draftBaseVersion: null,
  recoveredDraftKeys: new Map(), // noteId -> Set<localStorage key>
  saveTimer: null,
  retryTimer: null,
  saveChain: Promise.resolve(true),
  saveInFlightNoteId: null,
  saveInFlightKeepalive: false,
  saveState: 'saved',
  saveError: '',
  noteConflict: null, // { noteId, serverNote } when 409 VERSION_CONFLICT pauses autosave
  keepalivePending: null, // { noteId, version } tracked across pagehide/pageshow bfcache

  busyItems: new Set(),
  editingItemId: null,
  editDraft: { text: '', quantity: '', groupKey: 'other' },
  flashItemIds: new Set(),
  tempSeq: 0,

  addGroupKey: 'other',
  groupFilter: 'all',
  groupMenu: { open: false, seq: 0, mode: 'add', anchor: null, itemId: null },
  filterMoreOpen: false,
  groupBusy: false,
  drag: null,

  mobileView: 'list',
  historyPushed: false,

  // Sharing dialog
  share: { note: null, contacts: [], busy: false, seq: 0 },
  // Transfer-quantity dialog
  transfer: null,
};

/* ------------------------------------------------------------------ *
 * Toast & confirm dialog
 * ------------------------------------------------------------------ */

let toastTimer = null;
function toast(message, kind = 'info') {
  clearTimeout(toastTimer);
  dom.toast.textContent = message;
  dom.toast.dataset.kind = kind;
  dom.toast.hidden = false;
  dom.toast.classList.remove('show');
  void dom.toast.offsetWidth; // restart animation
  dom.toast.classList.add('show');
  toastTimer = setTimeout(() => {
    dom.toast.classList.remove('show');
    dom.toast.hidden = true;
  }, kind === 'error' ? 5000 : 2800);
}

function openModal(dialog) {
  if (typeof dialog.showModal === 'function') {
    if (!dialog.open) dialog.showModal();
  } else {
    dialog.setAttribute('open', '');
  }
}

function closeModal(dialog) {
  if (typeof dialog.close === 'function') {
    if (dialog.open) dialog.close();
  } else {
    dialog.removeAttribute('open');
  }
}

let dialogResolve = null;
function confirmDialog({ title, message, confirmText = 'Удалить', danger = true }) {
  if (typeof dom.dialog.showModal !== 'function') {
    return Promise.resolve(window.confirm(`${title}\n\n${message}`));
  }
  if (dialogResolve) dialogResolve(false);
  dom.dialogTitle.textContent = title;
  dom.dialogMessage.textContent = message;
  dom.dialogOk.textContent = confirmText;
  dom.dialogOk.className = danger ? 'btn danger' : 'btn primary';
  const previousFocus = document.activeElement;
  return new Promise((resolve) => {
    dialogResolve = (value) => {
      dialogResolve = null;
      closeModal(dom.dialog);
      if (previousFocus && previousFocus.isConnected && typeof previousFocus.focus === 'function') {
        previousFocus.focus({ preventScroll: true });
      }
      resolve(value);
    };
    openModal(dom.dialog);
    dom.dialogCancel.focus();
  });
}
dom.dialogOk.addEventListener('click', () => dialogResolve && dialogResolve(true));
dom.dialogCancel.addEventListener('click', () => dialogResolve && dialogResolve(false));
dom.dialog.addEventListener('cancel', (e) => {
  e.preventDefault();
  if (dialogResolve) dialogResolve(false);
});
dom.dialog.addEventListener('click', (e) => {
  if (e.target === dom.dialog && dialogResolve) dialogResolve(false); // backdrop click
});

function closeAllDialogs() {
  if (dialogResolve) dialogResolve(false);
  cancelDrag();
  closeGroupMenus({ restoreFocus: false });
  closeModal(dom.pwDialog);
  closeModal(dom.shareDialog);
  state.share.note = null;
  state.share.seq += 1;
  state.transfer = null;
  closeModal(dom.transferDialog);
}

/* ------------------------------------------------------------------ *
 * Theme
 * ------------------------------------------------------------------ */

function currentTheme() {
  if (window.__notesTheme && typeof window.__notesTheme.get === 'function') {
    return window.__notesTheme.get();
  }
  return document.documentElement.getAttribute('data-theme') === 'dark' ? 'dark' : 'light';
}

function renderThemeToggle() {
  const dark = currentTheme() === 'dark';
  const action = dark ? 'Переключить на светлую тему' : 'Переключить на тёмную тему';
  for (const btn of dom.themeToggles) {
    btn.textContent = btn.dataset.themeToggle === 'icon' ? (dark ? '🌙' : '☀️') : (dark ? '🌙 Тёмная' : '☀️ Светлая');
    btn.setAttribute('aria-label', action);
    btn.removeAttribute('aria-pressed');
    btn.title = action;
  }
}

function toggleTheme() {
  if (window.__notesTheme && typeof window.__notesTheme.toggle === 'function') {
    window.__notesTheme.toggle();
    return;
  }
  const next = currentTheme() === 'dark' ? 'light' : 'dark';
  document.documentElement.setAttribute('data-theme', next);
  if (document.body) {
    document.body.setAttribute('data-theme', next);
  }
  try {
    localStorage.setItem(THEME_KEY, next);
  } catch {
    /* storage unavailable */
  }
  renderThemeToggle();
}

for (const btn of dom.themeToggles) {
  btn.addEventListener('click', toggleTheme);
}

if (window.__notesTheme && typeof window.__notesTheme.onChange === 'function') {
  window.__notesTheme.onChange(renderThemeToggle);
}

/* ------------------------------------------------------------------ *
 * Screens
 * ------------------------------------------------------------------ */

function showScreen(name) {
  dom.boot.hidden = name !== 'boot';
  dom.auth.hidden = name !== 'auth';
  dom.pwchange.hidden = name !== 'pwchange';
  dom.app.hidden = name !== 'app';
}

async function boot() {
  showScreen('boot');
  dom.bootMessage.textContent = 'Проверяем сессию…';
  dom.bootRetry.hidden = true;
  try {
    const { user } = await api.me();
    enterApp(user);
  } catch (err) {
    if (err instanceof ApiError && err.status === 401) {
      showAuth();
    } else {
      dom.bootMessage.textContent = err.message || 'Не удалось подключиться к серверу';
      dom.bootRetry.hidden = false;
      dom.bootRetry.focus();
    }
  }
}
dom.bootRetry.addEventListener('click', boot);

// Show/hide password buttons.
for (const btn of document.querySelectorAll('[data-toggle-for]')) {
  btn.addEventListener('click', () => {
    const input = $(btn.dataset.toggleFor);
    if (!input) return;
    const show = input.type === 'password';
    input.type = show ? 'text' : 'password';
    btn.setAttribute('aria-pressed', String(show));
    btn.setAttribute('aria-label', show ? 'Скрыть пароль' : 'Показать пароль');
  });
}

function resetPasswordVisibility(root) {
  for (const btn of root.querySelectorAll('[data-toggle-for]')) {
    const input = $(btn.dataset.toggleFor);
    if (input) input.type = 'password';
    btn.setAttribute('aria-pressed', 'false');
    btn.setAttribute('aria-label', 'Показать пароль');
  }
}

/* ------------------------------------------------------------------ *
 * Login
 * ------------------------------------------------------------------ */

function showAuthError(message) {
  dom.authError.textContent = message;
  dom.authError.hidden = false;
}

function hideAuthError() {
  dom.authError.hidden = true;
  dom.authError.textContent = '';
}

function showAuth(notice = '') {
  showScreen('auth');
  if (notice) {
    dom.authNotice.textContent = notice;
    dom.authNotice.hidden = false;
  } else {
    dom.authNotice.hidden = true;
  }
  dom.authPass.value = '';
  resetPasswordVisibility(dom.auth);
  hideAuthError();
  setTimeout(() => (dom.authUser.value ? dom.authPass : dom.authUser).focus(), 0);
}

dom.authForm.addEventListener('submit', async (e) => {
  e.preventDefault();
  if (state.authBusy) return;
  const username = dom.authUser.value.trim();
  const password = dom.authPass.value;

  if (!USERNAME_RE.test(username)) {
    showAuthError('Логин: 3–32 символа, начинается с латинской буквы или цифры, далее _ . -');
    dom.authUser.focus();
    return;
  }
  if (password.length === 0) {
    showAuthError('Введите пароль');
    dom.authPass.focus();
    return;
  }

  state.authBusy = true;
  dom.authSubmit.disabled = true;
  dom.authSubmit.classList.add('loading');
  hideAuthError();
  try {
    const { user } = await api.login(username, password);
    dom.authPass.value = '';
    enterApp(user);
  } catch (err) {
    showAuthError(err.message || 'Не удалось выполнить вход');
    dom.authPass.focus();
    dom.authPass.select();
  } finally {
    state.authBusy = false;
    dom.authSubmit.disabled = false;
    dom.authSubmit.classList.remove('loading');
  }
});

/* ------------------------------------------------------------------ *
 * Password change (mandatory screen + dialog)
 * ------------------------------------------------------------------ */

function validateNewPassword(current, next, repeat, username) {
  if (!current) return { field: 'currentPassword', message: 'Введите текущий пароль' };
  if (next.length < PASSWORD_MIN) return { field: 'newPassword', message: `Новый пароль — не короче ${PASSWORD_MIN} символов` };
  if (next.length > PASSWORD_MAX) return { field: 'newPassword', message: `Новый пароль — не длиннее ${PASSWORD_MAX} символов` };
  if (new TextEncoder().encode(next).length > PASSWORD_MAX_BYTES) return { field: 'newPassword', message: 'Новый пароль слишком длинный' };
  if (next === current) return { field: 'newPassword', message: 'Новый пароль должен отличаться от текущего' };
  if (username && sameUser(next, username)) return { field: 'newPassword', message: 'Пароль не должен совпадать с логином' };
  if (next !== repeat) return { field: 'repeatPassword', message: 'Пароли не совпадают' };
  return null;
}

function bindPasswordForm(form, onSuccess) {
  const field = (name) => form.elements.namedItem(name);
  const errorBox = form.querySelector('[data-role="error"]');
  const submit = form.querySelector('button[type="submit"]');
  let busy = false;

  const showError = (message, name) => {
    errorBox.textContent = message;
    errorBox.hidden = false;
    const input = name ? field(name) : null;
    if (input) {
      input.focus();
      if (typeof input.select === 'function') input.select();
    }
  };
  const reset = () => {
    form.reset();
    errorBox.hidden = true;
    errorBox.textContent = '';
    const u = field('username');
    if (u && state.user) u.value = state.user.username;
    resetPasswordVisibility(form);
  };

  form.addEventListener('input', () => {
    if (!errorBox.hidden) errorBox.hidden = true;
  });
  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    if (busy || !state.user) return;
    const currentPassword = field('currentPassword').value;
    const newPassword = field('newPassword').value;
    const problem = validateNewPassword(currentPassword, newPassword, field('repeatPassword').value, state.user.username);
    if (problem) {
      showError(problem.message, problem.field);
      return;
    }
    const gen = state.sessionGen;
    busy = true;
    submit.disabled = true;
    submit.classList.add('loading');
    errorBox.hidden = true;
    try {
      const { user } = await api.changePassword(currentPassword, newPassword);
      if (gen !== state.sessionGen) return;
      reset();
      onSuccess(user);
    } catch (err) {
      if (gen !== state.sessionGen) return;
      if (isUnauthorized(err)) {
        onUnauthorized();
        return;
      }
      const wrongCurrent = err instanceof ApiError && err.code === 'INVALID_CREDENTIALS';
      showError(wrongCurrent ? 'Текущий пароль указан неверно' : (err.message || 'Не удалось сменить пароль'),
        wrongCurrent ? 'currentPassword' : 'newPassword');
    } finally {
      busy = false;
      submit.disabled = false;
      submit.classList.remove('loading');
    }
  });
  return { reset };
}

const pwScreenForm = bindPasswordForm(dom.pwchangeForm, (user) => {
  toast('Пароль изменён');
  enterApp(user);
});

const pwDialogForm = bindPasswordForm(dom.pwDialogForm, (user) => {
  state.user = { ...state.user, ...user };
  closeModal(dom.pwDialog);
  toast('Пароль изменён');
});

function showPasswordChange(user) {
  state.user = user;
  closeAllDialogs();
  dom.pwchangeUser.textContent = user.username;
  pwScreenForm.reset();
  showScreen('pwchange');
  setTimeout(() => dom.pwchangeForm.elements.namedItem('currentPassword').focus(), 0);
}

dom.changePwBtn.addEventListener('click', () => {
  if (!state.user) return;
  pwDialogForm.reset();
  openModal(dom.pwDialog);
  dom.pwDialogForm.elements.namedItem('currentPassword').focus();
});
dom.pwDialogCancel.addEventListener('click', () => closeModal(dom.pwDialog));

async function logout(button) {
  if (button.disabled) return;
  const gen = state.sessionGen;
  const uid = state.user && Number.isInteger(state.user.id) ? state.user.id : null;
  button.disabled = true;
  try {
    if (state.note) {
      const saved = await ensureSaved('Выйти без сохранения');
      if (!saved || gen !== state.sessionGen) return;
    }
    try {
      await api.logout();
    } catch (err) {
      if (gen !== state.sessionGen) return;
      if (!(err instanceof ApiError && err.status === 401)) {
        toast(err.message || 'Не удалось выйти', 'error');
        return;
      }
    }
    if (gen !== state.sessionGen && (!state.user || state.user.id !== uid)) return;
    purgeUserLocalDrafts(uid);
    resetWorkspace();
    showAuth();
  } finally {
    button.disabled = false;
  }
}
dom.logoutBtn.addEventListener('click', () => logout(dom.logoutBtn));
dom.pwchangeLogout.addEventListener('click', () => logout(dom.pwchangeLogout));

/* ------------------------------------------------------------------ *
 * Session lifecycle
 * ------------------------------------------------------------------ */

function enterApp(user) {
  if (!user || typeof user !== 'object') {
    showAuth();
    return;
  }
  if (user.mustChangePassword === true) {
    resetWorkspace();
    showPasswordChange(user);
    return;
  }
  state.sessionGen += 1;
  state.user = user;
  pruneExpiredLocalDrafts();
  dom.userName.textContent = user.username;
  dom.userAvatar.textContent = (user.username || '?').charAt(0).toUpperCase();
  dom.authNotice.hidden = true;
  showScreen('app');
  renderThemeToggle();
  closeEditor();
  setFilterUI();
  loadNotes();
  startNotePolling();
}

function resetWorkspace() {
  stopNotePolling();
  abortActivePoll();
  state.pollInFlight = false;
  clearTimeout(state.saveTimer);
  clearTimeout(state.retryTimer);
  clearTimeout(state.searchTimer);
  clearTimeout(toastTimer);
  toastTimer = null;
  if (state.listAbort) state.listAbort.abort();
  closeAllDialogs();
  clearNoteConflict();
  state.sessionGen += 1;
  state.user = null;
  state.notes = [];
  state.filter = 'all';
  state.scope = 'all';
  state.query = '';
  state.listSeq += 1;
  state.listLoading = false;
  state.loadingMore = false;
  state.hasMore = false;
  state.totalNotes = 0;
  state.nextCursor = null;
  state.openSeq += 1;
  state.navSeq += 1;
  state.activeId = null;
  state.note = null;
  state.creating = false;
  state.pending = {};
  state.pendingNoteId = null;
  state.inFlightFields = {};
  state.draftBaseVersion = null;
  state.recoveredDraftKeys = new Map();
  state.saveTimer = null;
  state.retryTimer = null;
  state.saveChain = Promise.resolve(true);
  state.saveInFlightNoteId = null;
  state.saveInFlightKeepalive = false;
  state.saveState = 'saved';
  state.saveError = '';
  state.keepalivePending = null;
  state.busyItems = new Set();
  state.editingItemId = null;
  state.addGroupKey = 'other';
  state.groupFilter = 'all';
  state.groupBusy = false;
  state.share.contacts = [];
  clearFlash();
  state.mobileView = 'list';
  state.historyPushed = false;
  dom.newText.disabled = false;
  dom.newShopping.disabled = false;
  dom.emptyNewText.disabled = false;
  dom.emptyNewShopping.disabled = false;
  dom.deleteBtn.disabled = false;
  dom.userName.textContent = '';
  dom.userAvatar.textContent = '';
  dom.search.value = '';
  dom.noteList.replaceChildren();
  dom.listStatus.replaceChildren();
  dom.loadMore.hidden = true;
  dom.editorMeta.textContent = '';
  dom.ownerPill.textContent = '';
  dom.ownerPill.hidden = true;
  dom.dialogTitle.textContent = '';
  dom.dialogMessage.textContent = '';
  dom.shareNoteTitle.textContent = '';
  dom.shareUser.replaceChildren();
  dom.shareUserHint.textContent = '';
  dom.contactInput.value = '';
  dom.contactChips.replaceChildren();
  dom.shareList.replaceChildren();
  hideShareError();
  dom.tqtyItem.textContent = '';
  dom.tqtyOrig.textContent = '';
  dom.tqtyInput.value = '';
  dom.tqtyHint.textContent = '';
  hideTransferError();
  dom.addGroupBtn.replaceChildren();
  dom.addRecentGroups.replaceChildren();
  dom.filterRecentGroups.replaceChildren();
  dom.addGroupList.replaceChildren();
  dom.filterMoreList.replaceChildren();
  dom.toast.classList.remove('show');
  dom.toast.hidden = true;
  dom.toast.textContent = '';
  closeEditor();
}

function onUnauthorized() {
  if (!state.user) return;
  resetWorkspace();
  showAuth('Сессия истекла. Пожалуйста, войдите снова.');
}

function onPasswordChangeRequired() {
  const user = state.user;
  if (!user) return;
  resetWorkspace();
  showPasswordChange({ ...user, mustChangePassword: true });
}

/** Handles errors that end the current workspace session. */
function handleSessionError(err) {
  if (isUnauthorized(err)) {
    onUnauthorized();
    return true;
  }
  if (isPasswordChangeRequired(err)) {
    onPasswordChangeRequired();
    return true;
  }
  return false;
}

function handleError(err, fallback = 'Что-то пошло не так') {
  if (handleSessionError(err)) return;
  toast((err && err.message) || fallback, 'error');
}

/* ------------------------------------------------------------------ *
 * Notes list
 * ------------------------------------------------------------------ */

function normType(type) {
  return type === 'todo' || type === 'shopping' ? 'todo' : 'text';
}

function normPermission(note) {
  if (note.isOwner === true || note.permission === 'owner') return 'owner';
  return note.permission === 'write' ? 'write' : 'read';
}

function toSummary(note) {
  const permission = normPermission(note);
  return {
    id: note.id,
    type: normType(note.type),
    title: note.title ?? '',
    content: note.content ?? '',
    pinned: Boolean(note.pinned),
    color: safeColor(note.color),
    ownerUsername: typeof note.ownerUsername === 'string' ? note.ownerUsername : '',
    isOwner: permission === 'owner',
    permission,
    shareCount: Number(note.shareCount) || 0,
    version: Number.isInteger(note.version) && note.version > 0 ? note.version : null,
    stats: {
      toBuyCount: Number(note.stats?.toBuyCount) || 0,
      boughtCount: Number(note.stats?.boughtCount) || 0,
    },
    createdAt: note.createdAt,
    updatedAt: note.updatedAt,
  };
}

function findSummary(id) {
  return state.notes.find((n) => n.id === id) || null;
}

/** Local edits on the open note always win over server copies. */
function overlayActive(summary) {
  const n = state.note;
  if (!n || summary.id !== n.id) return summary;
  summary.title = n.title;
  summary.content = n.content;
  summary.pinned = n.pinned;
  summary.color = n.color;
  summary.shareCount = n.shareCount;
  if (n.type === 'todo') summary.stats = { ...n.stats };
  return summary;
}

function matchesFilter(note) {
  const typeOk = state.filter === 'all' || state.filter === normType(note.type);
  const isOwner = normPermission(note) === 'owner';
  const scopeOk = state.scope === 'all' || (state.scope === 'mine' ? isOwner : !isOwner);
  return typeOk && scopeOk;
}

function upsertSummary(note) {
  const summary = overlayActive(toSummary(note));
  const idx = state.notes.findIndex((n) => n.id === summary.id);
  if (idx >= 0) state.notes[idx] = summary;
  else if (matchesFilter(summary)) state.notes.push(summary);
}

function sortNotes() {
  state.notes.sort((a, b) => {
    if (a.pinned !== b.pinned) return a.pinned ? -1 : 1;
    const ta = parseDate(a.updatedAt)?.getTime() || 0;
    const tb = parseDate(b.updatedAt)?.getTime() || 0;
    if (ta !== tb) return tb - ta;
    return b.id - a.id;
  });
}

async function loadNotes({ append = false, preserveCount = false } = {}) {
  if (append && (state.loadingMore || state.listLoading || !state.hasMore || !state.nextCursor)) return;
  const gen = state.sessionGen;
  const seq = append ? state.listSeq : ++state.listSeq;
  if (!append) {
    if (state.listAbort) state.listAbort.abort();
    const controller = new AbortController();
    const prevScroll = preserveCount ? dom.noteList.scrollTop : 0;
    const prevCount = state.notes.length;
    const targetCount = preserveCount
      ? Math.min(2000, Math.max(NOTES_PAGE_LIMIT, prevCount))
      : NOTES_PAGE_LIMIT;
    state.listAbort = controller;
    state.listLoading = true;
    state.loadingMore = false;
    if (!preserveCount) {
      state.hasMore = false;
      state.nextCursor = null;
    }
    state.listError = '';
    renderList();
    try {
      const collected = [];
      const seen = new Set();
      let cursor = null;
      let hasMore = false;
      let total = null;
      let pages = 0;
      const maxPages = Math.ceil(targetCount / 200) + 1;
      while (collected.length < targetCount && pages < maxPages) {
        pages += 1;
        const pageLimit = Math.min(200, targetCount - collected.length);
        const res = await api.listNotes(
          { type: state.filter, scope: state.scope, q: state.query, limit: pageLimit, cursor },
          { signal: controller.signal },
        );
        if (gen !== state.sessionGen || seq !== state.listSeq) return;
        const batch = Array.isArray(res.notes) ? res.notes : [];
        for (const n of batch) {
          if (!seen.has(n.id)) {
            seen.add(n.id);
            collected.push(overlayActive(toSummary(n)));
          }
        }
        hasMore = Boolean(res.hasMore && res.nextCursor);
        cursor = hasMore ? res.nextCursor : null;
        if (total === null && Number.isInteger(res.total)) total = res.total;
        if (!preserveCount || !hasMore || batch.length === 0) break;
      }
      state.notes = collected;
      state.nextCursor = cursor;
      state.hasMore = hasMore;
      state.totalNotes = total !== null ? total : state.notes.length;
      if (preserveCount && prevCount > 2000 && collected.length < prevCount && hasMore) {
        toast('Список обновлён с начала');
      }
    } catch (err) {
      if (gen !== state.sessionGen || seq !== state.listSeq || (err && err.name === 'AbortError')) return;
      if (handleSessionError(err)) return;
      state.listError = err.message || 'Не удалось загрузить заметки';
    } finally {
      if (gen === state.sessionGen && seq === state.listSeq) {
        state.listLoading = false;
        state.listAbort = null;
        renderList();
        if (preserveCount) dom.noteList.scrollTop = prevScroll;
      }
    }
    return;
  }

  state.loadingMore = true;
  renderList();
  try {
    const res = await api.listNotes({
      type: state.filter,
      scope: state.scope,
      q: state.query,
      limit: NOTES_PAGE_LIMIT,
      cursor: state.nextCursor,
    });
    if (gen !== state.sessionGen || seq !== state.listSeq) return;
    const rawIncoming = Array.isArray(res.notes) ? res.notes : [];
    const incoming = rawIncoming.map((n) => overlayActive(toSummary(n)));
    const idxById = new Map(state.notes.map((n, idx) => [n.id, idx]));
    for (const item of incoming) {
      const existingIdx = idxById.get(item.id);
      if (existingIdx !== undefined) {
        state.notes[existingIdx] = item;
      } else {
        idxById.set(item.id, state.notes.length);
        state.notes.push(item);
      }
    }
    state.nextCursor = res.hasMore && res.nextCursor ? res.nextCursor : null;
    state.hasMore = Boolean(state.nextCursor);
    state.totalNotes = Number.isInteger(res.total) ? res.total : state.notes.length;
  } catch (err) {
    if (gen !== state.sessionGen || seq !== state.listSeq) return;
    handleError(err, 'Не удалось загрузить ещё заметки');
  } finally {
    if (gen === state.sessionGen && seq === state.listSeq) {
      state.loadingMore = false;
      renderList();
    }
  }
}

dom.loadMore.addEventListener('click', () => loadNotes({ append: true }));

let listRenderQueued = false;
function scheduleListRender() {
  if (listRenderQueued) return;
  listRenderQueued = true;
  requestAnimationFrame(() => {
    listRenderQueued = false;
    renderList();
  });
}

function renderList() {
  sortNotes();
  const focused = document.activeElement;
  const focusedId = focused && dom.noteList.contains(focused) && focused.dataset ? focused.dataset.id : null;
  const status = dom.listStatus;
  status.replaceChildren();

  if (state.listError) {
    status.append(
      el('div', { className: 'alert error' },
        el('span', { text: state.listError }),
        el('button', { type: 'button', className: 'link-btn', text: 'Повторить', onclick: () => loadNotes() })),
    );
  }

  if (state.listLoading && state.notes.length === 0) {
    const skeleton = [];
    for (let i = 0; i < 4; i += 1) {
      skeleton.push(el('li', { className: 'note-skeleton', 'aria-hidden': 'true' },
        el('span', { className: 'sk sk-line short' }),
        el('span', { className: 'sk sk-line' }),
        el('span', { className: 'sk sk-line mid' })));
    }
    dom.noteList.replaceChildren(...skeleton);
    dom.noteList.setAttribute('aria-busy', 'true');
    dom.loadMore.hidden = true;
    return;
  }
  dom.noteList.removeAttribute('aria-busy');

  if (!state.listError && state.notes.length === 0) {
    let text;
    if (state.query) text = `Ничего не найдено по запросу «${state.query}»`;
    else if (state.scope === 'shared') text = 'Пока никто не поделился с вами заметками.';
    else if (state.filter === 'text') text = 'Заметок пока нет. Создайте первую!';
    else if (state.filter === 'todo') text = 'Списков ToDo пока нет';
    else text = 'Пока пусто. Создайте заметку или список ToDo.';
    status.append(el('p', { className: 'list-empty', text }));
  }

  dom.noteList.replaceChildren(...state.notes.map(renderNoteCard));
  dom.loadMore.hidden = !state.hasMore || state.notes.length === 0;
  dom.loadMore.disabled = state.loadingMore || state.listLoading;
  dom.loadMore.textContent = state.loadingMore ? 'Загрузка…' : 'Показать ещё';
  if (focusedId) {
    const card = dom.noteList.querySelector(`.note-card[data-id="${CSS.escape(focusedId)}"]`);
    if (card) card.focus({ preventScroll: true });
  }
}

function renderNoteCard(n) {
  const isTodo = n.type === 'todo';
  const title = n.title.trim();
  const children = [];

  children.push(el('div', { className: 'card-top' },
    el('span', { className: `type-chip ${isTodo ? 'shop' : 'text'}`, text: isTodo ? '✅ ToDo' : '📝 Заметка' }),
    n.pinned ? el('span', { className: 'card-pin', title: 'Закреплено', text: '📌' }) : null,
    n.isOwner && n.shareCount > 0
      ? el('span', {
        className: 'share-badge',
        title: `Доступ открыт: ${n.shareCount} ${plural(n.shareCount, 'пользователь', 'пользователя', 'пользователей')}`,
        text: `👥 ${n.shareCount}`,
      })
      : null,
    el('time', { className: 'card-time', datetime: n.updatedAt || '', title: formatLong(n.updatedAt), text: formatWhen(n.updatedAt) })));

  children.push(el('div', { className: title ? 'card-title' : 'card-title untitled', text: title || 'Без названия' }));

  if (!n.isOwner) {
    children.push(el('div', { className: 'card-owner' },
      el('span', { className: 'owner-chip', text: `От: ${n.ownerUsername || '—'}` }),
      el('span', {
        className: `perm-hint ${n.permission}`,
        text: n.permission === 'write' ? 'Можно править' : 'Только чтение',
      })));
  }

  if (isTodo) {
    const { toBuyCount, boughtCount } = n.stats;
    const total = toBuyCount + boughtCount;
    if (total === 0) {
      children.push(el('div', { className: 'progress empty', text: 'Список пуст' }));
    } else {
      const done = toBuyCount === 0;
      const fill = el('span', { className: 'progress-fill' });
      fill.style.width = `${Math.round((boughtCount / total) * 100)}%`;
      children.push(el('div', { className: done ? 'progress done' : 'progress' },
        el('span', { text: done ? 'Всё готово ✓' : `Сделать: ${toBuyCount} · Готово: ${boughtCount}` }),
        el('span', { className: 'progress-bar', 'aria-hidden': 'true' }, fill)));
    }
  } else {
    const preview = n.content.replace(/\s+/g, ' ').trim();
    children.push(el('div', { className: preview ? 'card-preview' : 'card-preview muted', text: preview ? preview.slice(0, 240) : 'Пустая заметка' }));
  }

  const button = el('button', {
    type: 'button',
    className: n.isOwner ? 'note-card' : 'note-card shared',
    dataset: { color: safeColor(n.color), id: String(n.id) },
    'aria-current': n.id === state.activeId ? 'true' : null,
    onclick: () => openNote(n.id),
  }, children);
  return el('li', {}, button);
}

function setFilterUI() {
  for (const pill of dom.filters) pill.setAttribute('aria-pressed', String(pill.dataset.filter === state.filter));
  for (const pill of dom.scopes) pill.setAttribute('aria-pressed', String(pill.dataset.scope === state.scope));
}

for (const pill of dom.filters) {
  pill.addEventListener('click', () => {
    if (state.filter === pill.dataset.filter) return;
    state.filter = pill.dataset.filter;
    setFilterUI();
    state.notes = [];
    state.nextCursor = null;
    loadNotes();
  });
}

for (const pill of dom.scopes) {
  pill.addEventListener('click', () => {
    if (state.scope === pill.dataset.scope) return;
    state.scope = pill.dataset.scope;
    setFilterUI();
    state.notes = [];
    state.nextCursor = null;
    loadNotes();
  });
}

dom.search.addEventListener('input', () => {
  clearTimeout(state.searchTimer);
  state.searchTimer = setTimeout(() => {
    const q = dom.search.value.trim();
    if (q === state.query) return;
    state.query = q;
    loadNotes();
  }, SEARCH_DELAY);
});
dom.search.addEventListener('keydown', (e) => {
  if (e.key === 'Escape' && dom.search.value) {
    e.preventDefault();
    dom.search.value = '';
    dom.search.dispatchEvent(new Event('input'));
  }
});

/* ------------------------------------------------------------------ *
 * Autosave pipeline
 * ------------------------------------------------------------------ */

function hasPending() {
  return Object.keys(state.pending).length > 0;
}

function isNoteConflicted(noteId = state.note?.id) {
  return Boolean(state.noteConflict && noteId !== null && noteId !== undefined && state.noteConflict.noteId === noteId);
}

function clearNoteConflict() {
  state.noteConflict = null;
  dom.conflictBanner.hidden = true;
  dom.conflictKeep.disabled = false;
  dom.conflictLoad.disabled = false;
}

function showNoteConflict(noteId) {
  state.noteConflict = { noteId, serverNote: null };
  dom.conflictText.textContent = 'Заметка изменена на другом устройстве. Выберите действие:';
  dom.conflictKeep.disabled = false;
  dom.conflictLoad.disabled = false;
  dom.conflictBanner.hidden = false;
  dom.saveRetry.hidden = true;
}

function setSaveState(next, error = '') {
  state.saveState = next;
  state.saveError = error;
  const labels = { saved: 'Сохранено', dirty: 'Сохранение…', saving: 'Сохранение…', error: 'Ошибка сохранения' };
  dom.saveStatus.textContent = labels[next] || '';
  dom.saveStatus.dataset.state = next;
  dom.saveStatus.title = error;
  dom.saveRetry.hidden = next !== 'error' || isNoteConflicted();
}

function draftStoragePrefix(noteId) {
  if (!state.user || !Number.isInteger(state.user.id) || !Number.isInteger(noteId)) return null;
  return `notes-draft:${state.user.id}:${noteId}:`;
}

function legacyDraftStorageKey(noteId) {
  if (!state.user || !Number.isInteger(state.user.id) || !Number.isInteger(noteId)) return null;
  return `notes-draft:${state.user.id}:${noteId}`;
}

function draftStorageKey(noteId) {
  const prefix = draftStoragePrefix(noteId);
  return prefix ? `${prefix}${TAB_ID}` : null;
}

function getCombinedDraftFields(noteId) {
  const out = {};
  if (state.saveInFlightNoteId === noteId && state.inFlightFields) Object.assign(out, state.inFlightFields);
  if (state.pendingNoteId === noteId && state.pending) Object.assign(out, state.pending);
  return out;
}

function hasAnyDraft(noteId) {
  return Object.keys(getCombinedDraftFields(noteId)).length > 0;
}

function noteFieldMatchesServer(key, localVal, serverVal) {
  if (key === 'title') {
    return String(localVal ?? '').trim() === String(serverVal ?? '').trim();
  }
  return localVal === serverVal;
}

function saveLocalDraft(noteId, baseVersionOverride = null) {
  const key = draftStorageKey(noteId);
  if (!key) return;
  const combined = getCombinedDraftFields(noteId);
  const editable = {};
  for (const k of ['title', 'content', 'color']) {
    if (k in combined) editable[k] = combined[k];
  }
  if (Object.keys(editable).length === 0) return;
  if (Number.isInteger(baseVersionOverride) && baseVersionOverride > 0) {
    state.draftBaseVersion = baseVersionOverride;
  } else if (state.draftBaseVersion === null && state.note && state.note.id === noteId && Number.isInteger(state.note.version)) {
    state.draftBaseVersion = state.note.version;
  }
  try {
    const payload = JSON.stringify({
      tabId: TAB_ID,
      baseVersion: Number.isInteger(state.draftBaseVersion) && state.draftBaseVersion > 0 ? state.draftBaseVersion : null,
      fields: editable,
      savedAt: Date.now(),
    });
    if (payload.length <= DRAFT_MAX_CHARS) {
      window.localStorage.setItem(key, payload);
    } else {
      window.localStorage.removeItem(key);
    }
  } catch {
    /* localStorage blocked or quota exceeded — drop any older stale copy */
    try { window.localStorage.removeItem(key); } catch { /* ignore */ }
  }
}

function parseStoredDraft(raw) {
  if (!raw) return null;
  try {
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== 'object' || !parsed.fields || typeof parsed.fields !== 'object') return null;
    const savedAt = typeof parsed.savedAt === 'number' && Number.isFinite(parsed.savedAt) ? parsed.savedAt : 0;
    if (savedAt > 0 && Date.now() - savedAt > DRAFT_MAX_AGE_MS) return null;
    const fields = {};
    if (typeof parsed.fields.title === 'string') fields.title = parsed.fields.title;
    if (typeof parsed.fields.content === 'string') fields.content = parsed.fields.content;
    if (typeof parsed.fields.color === 'string' && COLORS.includes(parsed.fields.color)) fields.color = parsed.fields.color;
    if (Object.keys(fields).length === 0) return null;
    return {
      tabId: typeof parsed.tabId === 'string' ? parsed.tabId : '',
      baseVersion: Number.isInteger(parsed.baseVersion) && parsed.baseVersion > 0 ? parsed.baseVersion : null,
      fields,
      savedAt,
    };
  } catch {
    return null;
  }
}

function pruneExpiredLocalDrafts() {
  try {
    const toRemove = [];
    for (let i = 0; i < window.localStorage.length; i += 1) {
      const k = window.localStorage.key(i);
      if (!k || !k.startsWith('notes-draft:')) continue;
      if (!parseStoredDraft(window.localStorage.getItem(k))) toRemove.push(k);
    }
    for (const k of toRemove) window.localStorage.removeItem(k);
  } catch { /* ignore */ }
}

function purgeUserLocalDrafts(userId) {
  if (!Number.isInteger(userId)) return;
  const prefix = `notes-draft:${userId}:`;
  try {
    const toRemove = [];
    for (let i = 0; i < window.localStorage.length; i += 1) {
      const k = window.localStorage.key(i);
      if (k && k.startsWith(prefix)) toRemove.push(k);
    }
    for (const k of toRemove) window.localStorage.removeItem(k);
  } catch { /* ignore */ }
}

function loadLocalDraft(noteId) {
  const prefix = draftStoragePrefix(noteId);
  const legacyKey = legacyDraftStorageKey(noteId);
  if (!prefix || !legacyKey) return null;
  try {
    const candidates = [];
    const staleKeys = [];
    for (let i = 0; i < window.localStorage.length; i += 1) {
      const k = window.localStorage.key(i);
      if (!k || (k !== legacyKey && !k.startsWith(prefix))) continue;
      const parsed = parseStoredDraft(window.localStorage.getItem(k));
      if (parsed) candidates.push({ key: k, ...parsed });
      else staleKeys.push(k);
    }
    for (const k of staleKeys) window.localStorage.removeItem(k);
    if (candidates.length === 0) return null;
    candidates.sort((a, b) => {
      if (a.tabId === TAB_ID && b.tabId !== TAB_ID) return -1;
      if (b.tabId === TAB_ID && a.tabId !== TAB_ID) return 1;
      return b.savedAt - a.savedAt;
    });
    return candidates[0];
  } catch {
    return null;
  }
}

function trackRecoveredDraftKey(noteId, key) {
  if (!key || !Number.isInteger(noteId)) return;
  let set = state.recoveredDraftKeys.get(noteId);
  if (!set) {
    set = new Set();
    state.recoveredDraftKeys.set(noteId, set);
  }
  set.add(key);
}

function clearLocalDraft(noteId, { allTabs = false } = {}) {
  const key = draftStorageKey(noteId);
  if (!key) return;
  try {
    window.localStorage.removeItem(key);
    const recovered = state.recoveredDraftKeys.get(noteId);
    if (recovered) {
      for (const rk of recovered) window.localStorage.removeItem(rk);
      state.recoveredDraftKeys.delete(noteId);
    }
    if (allTabs) {
      const prefix = draftStoragePrefix(noteId);
      const legacyKey = legacyDraftStorageKey(noteId);
      const toRemove = [];
      for (let i = 0; i < window.localStorage.length; i += 1) {
        const k = window.localStorage.key(i);
        if (k && (k === legacyKey || (prefix && k.startsWith(prefix)))) toRemove.push(k);
      }
      for (const k of toRemove) window.localStorage.removeItem(k);
    }
  } catch { /* ignore */ }
}

function markNoteMutated(note) {
  if (!note) return;
  note.mutationSeq = (note.mutationSeq || 0) + 1;
  abortActivePoll();
}

function queueSave(fields, delay = SAVE_DELAY) {
  if (!state.note) return;
  if (state.pendingNoteId !== state.note.id) {
    state.pending = {};
    state.pendingNoteId = state.note.id;
    if (state.saveInFlightNoteId !== state.note.id) state.draftBaseVersion = null;
  }
  if (state.draftBaseVersion === null && hasEditableNoteFields(fields) && Number.isInteger(state.note.version)) {
    state.draftBaseVersion = state.note.version;
  }
  Object.assign(state.pending, fields);
  markNoteMutated(state.note);
  saveLocalDraft(state.note.id);
  clearTimeout(state.retryTimer);
  if (isNoteConflicted(state.note.id)) {
    clearTimeout(state.saveTimer);
    state.saveTimer = null;
    return;
  }
  setSaveState('dirty');
  clearTimeout(state.saveTimer);
  state.saveTimer = setTimeout(() => {
    state.saveTimer = null;
    flushSave();
  }, delay);
}

/**
 * Sends pending changes (serialised: one PATCH in flight at a time).
 * Loops until all edits typed during an in-flight save are also persisted.
 */
async function flushSave() {
  clearTimeout(state.saveTimer);
  state.saveTimer = null;
  for (;;) {
    const chain = state.saveChain;
    const ok = await chain;
    if (chain !== state.saveChain) continue; // another save started meanwhile — wait for it
    if (!hasPending()) return ok !== false || state.saveState !== 'error';
    if (state.pendingNoteId === null) {
      state.pending = {};
      return true;
    }
    if (isNoteConflicted(state.pendingNoteId)) return false;
    clearTimeout(state.saveTimer);
    state.saveTimer = null;
    const noteId = state.pendingNoteId;
    const fields = state.pending;
    state.saveInFlightNoteId = noteId;
    state.inFlightFields = { ...fields };
    state.pending = {};
    state.saveChain = doSave(noteId, fields);
    const savedOk = await state.saveChain;
    if (!savedOk) return false;
  }
}

function hasEditableNoteFields(obj) {
  return 'title' in obj || 'content' in obj || 'color' in obj;
}

function fastForwardCleanEditor(active, serverNote, { skipFields = null } = {}) {
  if (!active || !serverNote || active.id !== serverNote.id) return;
  const skipped = (k) => Boolean(skipFields && (skipFields instanceof Set ? skipFields.has(k) : k in skipFields));
  if (Number.isInteger(serverNote.version) && serverNote.version > 0) active.version = serverNote.version;
  if (!skipped('title')) active.title = serverNote.title ?? '';
  if (!skipped('content')) active.content = serverNote.content ?? '';
  if (!skipped('color')) active.color = safeColor(serverNote.color);
  if (serverNote.updatedAt) active.updatedAt = serverNote.updatedAt;
  if (state.note === active) {
    if (!skipped('title') && dom.titleInput.value !== active.title) dom.titleInput.value = active.title;
    if (active.type === 'text' && !skipped('content') && dom.contentInput.value !== active.content) {
      dom.contentInput.value = active.content;
      updateCounter();
    } else if (active.type === 'todo' && Array.isArray(serverNote.items)) {
      const gen = state.sessionGen;
      const seq = state.openSeq;
      const snapMutSeq = active.mutationSeq || 0;
      const snapReorderSeq = active.reorderSeq || 0;
      if ((active.pendingOpCount || 0) > 0 || state.busyItems.size > 0 || active.bulkBusy) {
        refreshActiveNote();
      } else {
        const snapItems = serverNote.items;
        enqueueItemOp(active, async () => {
          if (gen !== state.sessionGen || seq !== state.openSeq || state.note !== active) return;
          if ((active.mutationSeq || 0) !== snapMutSeq || (active.reorderSeq || 0) !== snapReorderSeq
            || state.busyItems.size > 0 || active.bulkBusy) {
            refreshActiveNote();
            return;
          }
          applyServerItems(active, snapItems);
          renderItems();
        }, { mutate: false });
      }
    }
    renderControls();
    renderMeta();
  }
}

async function doSave(noteId, fields) {
  clearTimeout(state.retryTimer);
  const gen = state.sessionGen;
  const active = state.note && state.note.id === noteId ? state.note : null;
  if (active) setSaveState('saving');
  // A shared recipient's personal pin is a separate, pin-only PATCH.
  let parts = [fields];
  if (active && !active.isOwner && 'pinned' in fields && Object.keys(fields).length > 1) {
    const { pinned, ...rest } = fields;
    parts = [{ pinned }, rest];
  }
  state.saveInFlightNoteId = noteId;
  state.saveInFlightKeepalive = false;
  state.inFlightFields = { ...fields };
  if (active) markNoteMutated(active);
  let anyEditableConfirmed = false;
  try {
    let note = null;
    for (const part of parts) {
      const payload = { ...part };
      const partEditable = hasEditableNoteFields(part);
      const curActive = state.note && state.note.id === noteId ? state.note : active;
      if (partEditable && curActive && typeof curActive.version === 'number') {
        payload.expectedVersion = curActive.version;
      }
      const useKeepalive = document.visibilityState === 'hidden';
      state.saveInFlightKeepalive = useKeepalive;
      if (useKeepalive) {
        state.keepalivePending = {
          noteId,
          version: partEditable
            ? (payload.expectedVersion ?? (curActive ? curActive.version : null))
            : (curActive ? curActive.version : null),
        };
      }
      ({ note } = await api.patchNote(noteId, payload, { keepalive: useKeepalive }));
      if (gen !== state.sessionGen) return false;
      for (const k of Object.keys(part)) delete state.inFlightFields[k];
      if (note && curActive) {
        markNoteMutated(curActive);
        if (partEditable) {
          anyEditableConfirmed = true;
          if (Number.isInteger(note.version) && note.version > 0) {
            curActive.version = note.version;
            if (state.pendingNoteId === noteId && hasEditableNoteFields(getCombinedDraftFields(noteId))) {
              saveLocalDraft(noteId, note.version);
            } else {
              state.draftBaseVersion = note.version;
            }
          }
        } else if (
          Number.isInteger(note.version)
          && Number.isInteger(curActive.version)
          && note.version !== curActive.version
        ) {
          // Pin-only PATCH returned a newer server version edited elsewhere:
          // fast-forward a clean editor, or preserve our old baseVersion so editable drafts still get 409!
          const hasEditableDraftNow = hasEditableNoteFields(getCombinedDraftFields(noteId));
          if (!hasEditableDraftNow) {
            fastForwardCleanEditor(curActive, note);
          }
        }
      }
    }
    state.inFlightFields = {};
    if (state.saveInFlightNoteId === noteId) {
      state.saveInFlightNoteId = null;
      state.saveInFlightKeepalive = false;
    }
    if (state.keepalivePending && state.keepalivePending.noteId === noteId && !hasPending()) {
      state.keepalivePending = null;
    }
    applyServerNote(note, { allowVersionAdvance: anyEditableConfirmed });
    if (state.note && state.note.id === noteId && !hasPending() && !state.saveTimer) {
      state.draftBaseVersion = null;
      clearLocalDraft(noteId);
      setSaveState('saved');
    } else if (state.pendingNoteId === noteId && hasPending()) {
      saveLocalDraft(noteId);
    }
    return true;
  } catch (err) {
    if (gen !== state.sessionGen) return false;
    if (handleSessionError(err)) return false;
    if (isNotFound(err)) {
      state.inFlightFields = {};
      if (state.pendingNoteId === noteId) state.pending = {};
      state.draftBaseVersion = null;
      removeNoteLocally(noteId);
      toast('Заметка удалена или доступ к ней закрыт', 'error');
      return true;
    }
    if (isForbidden(err)) {
      // Permission was revoked/downgraded: these edits can never be saved.
      state.inFlightFields = {};
      if (state.pendingNoteId === noteId) state.pending = {};
      state.draftBaseVersion = null;
      clearLocalDraft(noteId);
      toast(`${err.message || 'Доступ только для чтения'} — изменения не сохранены`, 'error');
      if (state.note && state.note.id === noteId) {
        setSaveState('saved');
        refreshActiveNote();
      }
      return true;
    }
    // Put the unsent fields back unless newer values were typed meanwhile.
    const remaining = { ...state.inFlightFields };
    state.inFlightFields = {};
    if (state.saveInFlightNoteId === noteId) {
      state.saveInFlightNoteId = null;
      state.saveInFlightKeepalive = false;
    }
    if (state.note && state.note.id === noteId) {
      if (state.pendingNoteId !== noteId) {
        state.pending = {};
        state.pendingNoteId = noteId;
      }
      for (const [key, value] of Object.entries(remaining)) {
        if (!(key in state.pending)) state.pending[key] = value;
      }
      saveLocalDraft(noteId);
      if (isVersionConflict(err)) {
        const msg = 'Заметка изменена на другом устройстве';
        showNoteConflict(noteId);
        setSaveState('error', msg);
        toast('Заметка изменена на другом устройстве — выберите действие', 'error');
        api.getNote(noteId).then(({ note: serverNote }) => {
          if (gen !== state.sessionGen || !isNoteConflicted(noteId) || !serverNote) return;
          const norm = normalizeNote(serverNote);
          state.noteConflict.serverNote = norm;
          if (norm.updatedAt) {
            dom.conflictText.textContent = `Заметка изменена на другом устройстве (${formatWhen(norm.updatedAt)}). Выберите действие:`;
          }
        }).catch(() => {});
        return false;
      }
      if (!state.saveTimer) setSaveState('error', err.message || '');
      if (isTransient(err)) {
        state.retryTimer = setTimeout(() => {
          if (gen === state.sessionGen && state.note && state.note.id === noteId && state.saveState === 'error') {
            flushSave();
          }
        }, RETRY_DELAY);
      }
    }
    return false;
  } finally {
    if (state.saveInFlightNoteId === noteId) {
      state.saveInFlightNoteId = null;
      state.saveInFlightKeepalive = false;
      state.inFlightFields = {};
    }
  }
}

function applyServerNote(note, { allowVersionAdvance = true } = {}) {
  if (!note || typeof note !== 'object') return;
  const n = state.note;
  if (n && n.id === note.id) {
    // Editable fields stay local (they may be newer); take server metadata.
    n.updatedAt = note.updatedAt;
    if (allowVersionAdvance && Number.isInteger(note.version) && note.version > 0) n.version = note.version;
    const permission = normPermission(note);
    const roleChanged = permission !== n.permission;
    n.permission = permission;
    n.isOwner = permission === 'owner';
    if (typeof note.ownerUsername === 'string') n.ownerUsername = note.ownerUsername;
    if (n.isOwner) {
      n.shareCount = Number(note.shareCount) || 0;
      if (Array.isArray(note.shares)) n.shares = note.shares;
    }
    if (n.type === 'todo' && (Array.isArray(note.groups) || Array.isArray(note.recentGroupKeys))) {
      syncNoteGroups(n, note);
      renderGroupPicker();
      renderGroupFilterBar();
    }
    renderMeta();
    renderRole();
    if (roleChanged && n.type === 'todo') renderItems();
  }
  upsertSummary(note);
  scheduleListRender();
}

function discardPending() {
  clearTimeout(state.saveTimer);
  clearTimeout(state.retryTimer);
  state.saveTimer = null;
  if (state.pendingNoteId !== null) clearLocalDraft(state.pendingNoteId);
  if (state.note) clearLocalDraft(state.note.id);
  state.pending = {};
  state.draftBaseVersion = null;
  clearNoteConflict();
  if (state.note) setSaveState('saved');
}

async function resolveConflictKeep() {
  const note = state.note;
  if (!note || !isNoteConflicted(note.id)) return;
  const gen = state.sessionGen;
  dom.conflictKeep.disabled = true;
  dom.conflictLoad.disabled = true;
  try {
    const { note: fresh } = await api.getNote(note.id);
    if (gen !== state.sessionGen || state.note !== note || !isNoteConflicted(note.id)) return;
    normalizeNote(fresh);
    if (Number.isInteger(fresh.version) && fresh.version > 0) {
      note.version = fresh.version;
      state.draftBaseVersion = fresh.version;
    }
    clearNoteConflict();
    if (state.pendingNoteId !== note.id) {
      state.pending = {};
      state.pendingNoteId = note.id;
    }
    // Persist the full displayed note state so non-pending fields cannot diverge
    // from the server copy and silently overwrite remote edits on a later keystroke.
    state.pending.title = note.title;
    if (note.type === 'text') state.pending.content = note.content;
    state.pending.color = note.color;
    saveLocalDraft(note.id, fresh.version);
    const ok = await flushSave();
    if (ok && gen === state.sessionGen && state.note === note) {
      if (note.type === 'todo') refreshActiveNote();
      toast('Ваши изменения сохранены');
    }
  } catch (err) {
    if (gen !== state.sessionGen) return;
    if (isNotFound(err)) {
      clearNoteConflict();
      discardPending();
      removeNoteLocally(note.id);
      toast('Заметка удалена или доступ к ней закрыт', 'error');
      return;
    }
    dom.conflictKeep.disabled = false;
    dom.conflictLoad.disabled = false;
    handleError(err, 'Не удалось сохранить изменения');
  }
}

async function resolveConflictLoad() {
  const note = state.note;
  if (!note || !isNoteConflicted(note.id)) return;
  const gen = state.sessionGen;
  dom.conflictKeep.disabled = true;
  dom.conflictLoad.disabled = true;
  try {
    const { note: fresh } = await api.getNote(note.id);
    if (gen !== state.sessionGen || state.note !== note) return;
    clearNoteConflict();
    discardPending();
    showNote(fresh, { preservePending: false, preserveGroups: true });
    toast('Загружена версия с сервера');
  } catch (err) {
    if (gen !== state.sessionGen) return;
    if (isNotFound(err)) {
      clearNoteConflict();
      discardPending();
      removeNoteLocally(note.id);
      toast('Заметка удалена или доступ к ней закрыт', 'error');
      return;
    }
    dom.conflictKeep.disabled = false;
    dom.conflictLoad.disabled = false;
    handleError(err, 'Не удалось загрузить заметку');
  }
}

/** Flush; if saving fails, ask whether to continue without saving. */
async function ensureSaved(continueText = 'Продолжить без сохранения') {
  if (await flushSave()) return true;
  if (!state.user) return false;
  const proceed = await confirmDialog({
    title: 'Изменения не сохранены',
    message: `${state.saveError || 'Не удалось сохранить изменения.'} Последние правки будут потеряны.`,
    confirmText: continueText,
    danger: true,
  });
  if (proceed) discardPending();
  return proceed;
}

dom.saveRetry.addEventListener('click', () => flushSave());
dom.conflictKeep.addEventListener('click', resolveConflictKeep);
dom.conflictLoad.addEventListener('click', resolveConflictLoad);

/* ------------------------------------------------------------------ *
 * Editor: open / close / create / delete
 * ------------------------------------------------------------------ */

function canEdit() {
  const n = state.note;
  return Boolean(n) && (n.isOwner || n.permission === 'write');
}

function closeEditor() {
  abortActivePoll();
  cancelDrag();
  closeGroupMenus({ restoreFocus: false });
  clearNoteConflict();
  state.activeId = null;
  state.note = null;
  state.editingItemId = null;
  state.addGroupKey = 'other';
  state.groupFilter = 'all';
  dom.editor.hidden = true;
  dom.editorLoading.hidden = true;
  dom.emptyState.hidden = false;
  dom.titleInput.value = '';
  dom.contentInput.value = '';
  dom.addText.value = '';
  dom.addQty.value = '';
  dom.listToBuy.replaceChildren();
  dom.listBought.replaceChildren();
  if (state.share.note) {
    closeModal(dom.shareDialog);
    state.share.note = null;
  }
  if (state.transfer) {
    state.transfer = null;
    closeModal(dom.transferDialog);
  }
  setListView();
}

function removeNoteLocally(noteId) {
  clearLocalDraft(noteId, { allTabs: true });
  if (state.pendingNoteId === noteId) {
    clearTimeout(state.saveTimer);
    clearTimeout(state.retryTimer);
    state.saveTimer = null;
    state.retryTimer = null;
    state.pending = {};
    state.pendingNoteId = null;
    state.draftBaseVersion = null;
    state.saveState = 'saved';
    state.saveError = '';
    if (state.keepalivePending && state.keepalivePending.noteId === noteId) {
      state.keepalivePending = null;
    }
  }
  if (isNoteConflicted(noteId)) clearNoteConflict();
  state.notes = state.notes.filter((n) => n.id !== noteId);
  if (state.activeId === noteId) {
    state.openSeq += 1;
    closeEditor();
  }
  renderList();
}

async function openNote(id) {
  if (state.activeId === id && state.note) {
    enterEditorView();
    return;
  }
  const gen = state.sessionGen;
  const navSeq = ++state.navSeq;
  for (;;) {
    if (!(await ensureSaved()) || gen !== state.sessionGen || navSeq !== state.navSeq) return;
    const prevNote = state.note;
    const chain = prevNote && prevNote.itemChain;
    if (chain) {
      await chain;
      if (gen !== state.sessionGen || navSeq !== state.navSeq) return;
    }
    const moreItems = Boolean(state.note && state.note.itemChain && state.note.itemChain !== chain);
    const moreEdits = hasPending() || state.saveTimer !== null || state.saveInFlightNoteId !== null;
    if (!moreItems && !moreEdits) break;
  }
  clearTimeout(state.saveTimer);
  state.saveTimer = null;
  const seq = ++state.openSeq;
  cancelDrag();
  closeGroupMenus({ restoreFocus: false });
  clearNoteConflict();
  state.activeId = id;
  state.note = null;
  state.editingItemId = null;
  state.addGroupKey = 'other';
  state.groupFilter = 'all';
  state.busyItems = new Set();
  clearFlash();
  dom.emptyState.hidden = true;
  dom.editor.hidden = true;
  dom.editorLoading.hidden = false;
  renderList();
  enterEditorView();
  try {
    const { note } = await api.getNote(id);
    if (gen !== state.sessionGen || seq !== state.openSeq) return;
    showNote(note);
  } catch (err) {
    if (gen !== state.sessionGen || seq !== state.openSeq) return;
    if (isNotFound(err)) {
      toast('Заметка не найдена — возможно, она удалена или доступ закрыт', 'error');
      removeNoteLocally(id);
      return;
    }
    closeEditor();
    renderList();
    handleError(err, 'Не удалось открыть заметку');
  }
}

/** Re-fetches the open note in place (queued behind item ops so nothing is clobbered). */
async function refreshActiveNote() {
  const note = state.note;
  if (!note || note.refreshQueued) return;
  const gen = state.sessionGen;
  const seq = state.openSeq;
  note.refreshQueued = true;
  await enqueueItemOp(note, async () => {
    note.refreshQueued = false;
    if (gen !== state.sessionGen || seq !== state.openSeq || state.note !== note) return;
    const startMutSeq = note.mutationSeq || 0;
    try {
      const { note: fresh } = await api.getNote(note.id);
      if (gen !== state.sessionGen || seq !== state.openSeq || state.note !== note) return;
      normalizeNote(fresh);
      if (Number.isInteger(fresh.version) && Number.isInteger(note.version) && fresh.version < note.version) return;
      const shopScroll = dom.shoppingView.scrollTop;
      const toBuyScroll = dom.listToBuy.scrollTop;
      const boughtScroll = dom.listBought.scrollTop;
      const contentScroll = dom.contentInput.scrollTop;

      const freshEditable = fresh.isOwner || fresh.permission === 'write';
      const combinedDraft = getCombinedDraftFields(note.id);
      const hasInFlight = state.saveInFlightNoteId === note.id && Object.keys(state.inFlightFields).length > 0;
      const mutatedMeanwhile = (note.mutationSeq || 0) !== startMutSeq;
      const keepDraft = freshEditable && (Object.keys(combinedDraft).length > 0 || hasInFlight);
      const draftHasEditable = keepDraft && hasEditableNoteFields(combinedDraft);
      const baseVer = state.draftBaseVersion ?? note.version;
      const versionDiverged = draftHasEditable
        && !hasInFlight
        && !mutatedMeanwhile
        && Number.isInteger(baseVer)
        && Number.isInteger(fresh.version)
        && fresh.version !== baseVer;

      note.type = fresh.type;
      note.permission = fresh.permission;
      note.isOwner = fresh.isOwner;
      note.ownerUsername = fresh.ownerUsername;
      note.shareCount = fresh.shareCount;
      note.shares = fresh.shares;
      // Never advance base version across in-flight PATCHes, concurrent mutations, or unsaved editable drafts.
      if (!versionDiverged && !hasInFlight && !mutatedMeanwhile && !draftHasEditable) {
        note.version = fresh.version;
      }
      note.createdAt = fresh.createdAt;
      note.updatedAt = fresh.updatedAt;
      for (const key of ['title', 'content', 'color', 'pinned']) {
        if (key === 'pinned' && mutatedMeanwhile) continue;
        if (!(keepDraft && key in combinedDraft) && !(mutatedMeanwhile && key in combinedDraft)) {
          note[key] = fresh[key];
        }
      }
      if (!freshEditable) {
        clearTimeout(state.saveTimer);
        clearTimeout(state.retryTimer);
        state.saveTimer = null;
        state.retryTimer = null;
        if (state.pendingNoteId === note.id) state.pending = {};
        state.draftBaseVersion = null;
        clearLocalDraft(note.id);
        clearNoteConflict();
        setSaveState('saved');
      } else if (versionDiverged) {
        clearTimeout(state.saveTimer);
        state.saveTimer = null;
        showNoteConflict(note.id);
        state.noteConflict.serverNote = fresh;
        if (fresh.updatedAt) {
          dom.conflictText.textContent = `Заметка изменена на другом устройстве (${formatWhen(fresh.updatedAt)}). Выберите действие:`;
        }
        setSaveState('error', 'Заметка изменена на другом устройстве');
      } else if (!keepDraft && !hasInFlight && !mutatedMeanwhile && state.saveTimer === null && state.pendingNoteId === note.id) {
        clearTimeout(state.retryTimer);
        state.pending = {};
        state.draftBaseVersion = null;
        clearLocalDraft(note.id);
        clearNoteConflict();
        setSaveState('saved');
      }

      if (dom.titleInput.value !== note.title) dom.titleInput.value = note.title;
      renderRole();
      renderControls();
      renderMeta();
      if (note.type === 'todo') {
        syncNoteGroups(note, fresh);
        applyServerItems(note, fresh.items);
        if (!freshEditable) state.editingItemId = null;
        renderGroupPicker();
        renderGroupFilterBar();
        renderItems();
        dom.shoppingView.scrollTop = shopScroll;
        dom.listToBuy.scrollTop = toBuyScroll;
        dom.listBought.scrollTop = boughtScroll;
      } else {
        if (dom.contentInput.value !== note.content) dom.contentInput.value = note.content;
        updateCounter();
        dom.contentInput.scrollTop = contentScroll;
      }
      upsertSummary(note);
      scheduleListRender();
    } catch (err) {
      if (gen !== state.sessionGen || seq !== state.openSeq || state.note !== note) return;
      if (isNotFound(err)) {
        toast('Доступ к заметке закрыт', 'error');
        removeNoteLocally(note.id);
        return;
      }
      handleError(err, 'Не удалось обновить заметку');
    }
  });
}

function isAnyDialogOpen() {
  return Boolean(dom.dialog.open || dom.pwDialog.open || dom.shareDialog.open || dom.transferDialog.open);
}

function canPollActiveNote(note) {
  if (!note || !state.user || document.hidden || dom.app.hidden) return false;
  if (navigator.onLine === false) return false;
  if (state.note !== note || state.activeId !== note.id) return false;
  if (isNoteConflicted(note.id)) return false;
  if (state.pendingNoteId === note.id && (hasPending() || state.saveTimer !== null || state.saveInFlightNoteId === note.id)) {
    return false;
  }
  if (state.busyItems.size > 0 || note.bulkBusy || note.refreshQueued || state.groupBusy) return false;
  if (state.editingItemId !== null) return false;
  if (state.drag && state.drag.active) return false;
  if (state.groupMenu.open || state.filterMoreOpen || isAnyDialogOpen()) return false;
  return true;
}

function hasNoteChanged(local, fresh) {
  if (
    local.type !== fresh.type
    || local.title !== fresh.title
    || local.content !== fresh.content
    || local.color !== fresh.color
    || local.pinned !== fresh.pinned
    || local.permission !== fresh.permission
    || local.isOwner !== fresh.isOwner
    || local.version !== fresh.version
    || local.updatedAt !== fresh.updatedAt
    || local.shareCount !== fresh.shareCount
  ) {
    return true;
  }
  if (local.type === 'todo') {
    const localItems = local.items.filter((i) => i.id > 0);
    if (localItems.length !== fresh.items.length) return true;
    for (let idx = 0; idx < fresh.items.length; idx += 1) {
      const a = localItems[idx];
      const b = fresh.items[idx];
      if (
        a.id !== b.id
        || a.text !== b.text
        || a.quantity !== b.quantity
        || a.status !== b.status
        || a.position !== b.position
        || a.groupKey !== b.groupKey
        || a.version !== b.version
      ) {
        return true;
      }
    }
    const localGroups = Array.isArray(local.groups) ? local.groups : [];
    const freshGroups = Array.isArray(fresh.groups) ? fresh.groups : [];
    if (localGroups.length !== freshGroups.length) return true;
    for (let idx = 0; idx < freshGroups.length; idx += 1) {
      const a = localGroups[idx];
      const b = freshGroups[idx];
      if (a.key !== b.key || a.name !== b.name || a.color !== b.color || a.builtin !== b.builtin || a.isOwner !== b.isOwner) {
        return true;
      }
    }
    const localRec = Array.isArray(local.recentGroupKeys) ? local.recentGroupKeys : [];
    const freshRec = Array.isArray(fresh.recentGroupKeys) ? fresh.recentGroupKeys : [];
    if (localRec.length !== freshRec.length) return true;
    for (let idx = 0; idx < freshRec.length; idx += 1) {
      if (localRec[idx] !== freshRec[idx]) return true;
    }
  }
  return false;
}

function abortActivePoll() {
  if (state.pollAbort) {
    try { state.pollAbort.abort(); } catch { /* ignore */ }
    state.pollAbort = null;
  }
}

function stopNotePolling() {
  clearInterval(state.pollTimer);
  state.pollTimer = null;
  abortActivePoll();
}

function startNotePolling() {
  stopNotePolling();
  if (!state.user || document.hidden) return;
  state.pollTimer = setInterval(() => {
    pollActiveNote();
  }, POLL_INTERVAL);
}

/** Silently polls the open note every POLL_INTERVAL ms when idle and updates only if changed. */
async function pollActiveNote() {
  const note = state.note;
  if (state.pollInFlight || !canPollActiveNote(note)) return;
  const gen = state.sessionGen;
  const seq = state.openSeq;
  const startMutSeq = note.mutationSeq || 0;
  const startNoteVer = Number.isInteger(note.version) ? note.version : 0;
  const ac = new AbortController();
  state.pollAbort = ac;
  const timeoutId = setTimeout(() => {
    try { ac.abort(); } catch { /* ignore */ }
  }, Math.max(4000, POLL_INTERVAL - 1000));
  state.pollInFlight = true;
  try {
    const { note: fresh } = await api.getNote(note.id, { signal: ac.signal });
    if (ac.signal.aborted) return;
    if (gen !== state.sessionGen || seq !== state.openSeq || !canPollActiveNote(note)) return;
    if ((note.mutationSeq || 0) !== startMutSeq) return;
    normalizeNote(fresh);
    if (Number.isInteger(fresh.version) && startNoteVer > 0 && fresh.version < startNoteVer) return;
    if (!hasNoteChanged(note, fresh)) return;

    await enqueueItemOp(note, async () => {
      if (gen !== state.sessionGen || seq !== state.openSeq || !canPollActiveNote(note)) return;
      if ((note.mutationSeq || 0) !== startMutSeq) return;
      if (Number.isInteger(fresh.version) && Number.isInteger(note.version) && fresh.version < note.version) return;
      const wasEditable = canEdit();
      const shopScroll = dom.shoppingView.scrollTop;
      const toBuyScroll = dom.listToBuy.scrollTop;
      const boughtScroll = dom.listBought.scrollTop;
      const contentScroll = dom.contentInput.scrollTop;

      note.type = fresh.type;
      note.permission = fresh.permission;
      note.isOwner = fresh.isOwner;
      note.ownerUsername = fresh.ownerUsername;
      note.shareCount = fresh.shareCount;
      note.shares = fresh.shares;
      note.version = fresh.version;
      note.createdAt = fresh.createdAt;
      note.updatedAt = fresh.updatedAt;
      note.title = fresh.title;
      note.content = fresh.content;
      note.color = fresh.color;
      note.pinned = fresh.pinned;

      if (dom.titleInput.value !== note.title) dom.titleInput.value = note.title;
      renderRole();
      renderControls();
      renderMeta();
      if (note.type === 'todo') {
        syncNoteGroups(note, fresh);
        applyServerItems(note, fresh.items);
        renderGroupPicker();
        renderGroupFilterBar();
        renderItems();
        dom.shoppingView.scrollTop = shopScroll;
        dom.listToBuy.scrollTop = toBuyScroll;
        dom.listBought.scrollTop = boughtScroll;
      } else {
        if (dom.contentInput.value !== note.content) dom.contentInput.value = note.content;
        updateCounter();
        dom.contentInput.scrollTop = contentScroll;
      }
      upsertSummary(note);
      scheduleListRender();
      if (wasEditable && !canEdit()) toast('Доступ изменён на «Только чтение»');
    }, { mutate: false });
  } catch (err) {
    if (ac.signal.aborted || (err && err.name === 'AbortError')) return;
    if (gen !== state.sessionGen || seq !== state.openSeq || state.note !== note) return;
    if (handleSessionError(err)) return;
    if (isNotFound(err)) {
      toast('Заметка удалена или доступ к ней закрыт', 'error');
      removeNoteLocally(note.id);
    }
    // Silently ignore transient network/5xx errors during background polling.
  } finally {
    clearTimeout(timeoutId);
    if (state.pollAbort === ac) state.pollAbort = null;
    state.pollInFlight = false;
  }
}

function normalizeNote(note) {
  const permission = normPermission(note);
  note.type = normType(note.type);
  note.title = note.title ?? '';
  note.content = note.content ?? '';
  note.pinned = Boolean(note.pinned);
  note.color = safeColor(note.color);
  note.permission = permission;
  note.isOwner = permission === 'owner';
  note.ownerUsername = typeof note.ownerUsername === 'string' ? note.ownerUsername : '';
  note.shareCount = Number(note.shareCount) || 0;
  note.version = Number.isInteger(note.version) && note.version > 0 ? note.version : null;
  note.shares = Array.isArray(note.shares) ? note.shares : [];
  note.items = Array.isArray(note.items) ? note.items.map(normItem) : [];
  if (note.type === 'todo') syncNoteGroups(note, note);
  note.stats = {
    toBuyCount: Number(note.stats?.toBuyCount) || 0,
    boughtCount: Number(note.stats?.boughtCount) || 0,
  };
  return note;
}

function showNote(note, { preservePending = false, preserveGroups = false } = {}) {
  if (!preservePending) {
    clearTimeout(state.saveTimer);
    state.saveTimer = null;
  }
  clearTimeout(state.retryTimer);
  cancelDrag();
  closeGroupMenus({ restoreFocus: false });
  clearNoteConflict();
  if (state.share.note && state.share.note.id !== note.id) {
    closeModal(dom.shareDialog);
    state.share.note = null;
    state.share.seq += 1;
  }
  if (state.transfer && state.transfer.noteId !== note.id) {
    state.transfer = null;
    closeModal(dom.transferDialog);
  }
  if (!preserveGroups || state.activeId !== note.id) {
    state.addGroupKey = 'other';
    state.groupFilter = 'all';
  }
  const keptPending = preservePending && state.pendingNoteId === note.id ? { ...state.pending } : null;
  const keptSaveState = preservePending ? state.saveState : 'saved';
  const keptSaveError = preservePending ? state.saveError : '';
  state.note = normalizeNote(note);
  if (state.note.type === 'todo') syncNoteGroups(state.note, state.note);
  const savedDraft = !keptPending && (state.note.isOwner || state.note.permission === 'write')
    ? loadLocalDraft(state.note.id)
    : null;
  let restoredDraftFields = null;
  let restoredConflictServer = null;
  state.draftBaseVersion = null;
  if (savedDraft) {
    trackRecoveredDraftKey(state.note.id, savedDraft.key);
    const diff = {};
    for (const [k, v] of Object.entries(savedDraft.fields)) {
      if (!noteFieldMatchesServer(k, v, state.note[k])) diff[k] = v;
    }
    if (Object.keys(diff).length === 0) {
      clearLocalDraft(state.note.id);
    } else {
      restoredDraftFields = diff;
      state.draftBaseVersion = savedDraft.baseVersion ?? state.note.version;
      if (savedDraft.baseVersion !== null && state.note.version !== null && savedDraft.baseVersion !== state.note.version) {
        restoredConflictServer = { ...state.note };
      }
    }
  }
  const effectivePending = keptPending || restoredDraftFields;
  if (effectivePending) {
    for (const key of ['title', 'content', 'color', 'pinned']) {
      if (key in effectivePending) state.note[key] = effectivePending[key];
    }
  }
  state.activeId = note.id;
  state.pending = effectivePending ? { ...effectivePending } : {};
  state.pendingNoteId = note.id;
  state.editingItemId = null;
  state.busyItems = new Set();
  clearFlash();
  upsertSummary(state.note);
  renderEditor();
  if (keptPending && Object.keys(keptPending).length > 0) {
    setSaveState(keptSaveState, keptSaveError);
  } else if (restoredDraftFields) {
    if (restoredConflictServer) {
      showNoteConflict(state.note.id);
      state.noteConflict.serverNote = restoredConflictServer;
      if (restoredConflictServer.updatedAt) {
        dom.conflictText.textContent = `Заметка изменена на другом устройстве (${formatWhen(restoredConflictServer.updatedAt)}). Выберите действие:`;
      }
      setSaveState('error', 'Заметка изменена на другом устройстве');
      toast('Найден локальный черновик — выберите действие', 'error');
    } else {
      setSaveState('dirty');
      toast('Восстановлен несохранённый черновик');
      flushSave();
    }
  }
  renderList();
  enterEditorView();
}

async function createNote(type) {
  if (state.creating) return;
  state.creating = true;
  const gen = state.sessionGen;
  const buttons = [dom.newText, dom.newShopping, dom.emptyNewText, dom.emptyNewShopping];
  buttons.forEach((b) => { b.disabled = true; });
  try {
    if (!(await ensureSaved()) || gen !== state.sessionGen) return;
    const openSeq = state.openSeq;
    const { note } = await api.createNote({ type, title: '' });
    if (gen !== state.sessionGen) return;
    if (
      openSeq !== state.openSeq
      || hasPending()
      || state.saveTimer !== null
      || state.saveInFlightNoteId !== null
      || state.editingItemId !== null
      || state.busyItems.size > 0
      || (state.drag && state.drag.active)
      || isAnyDialogOpen()
      || Boolean(state.note && (state.note.bulkBusy || (state.note.pendingOpCount || 0) > 0))
      || state.groupBusy
      || Boolean(state.note && state.note.type === 'todo' && (dom.addText.value.trim() || dom.addQty.value.trim()))
    ) {
      // User switched or resumed editing while create was in flight — keep their draft safe.
      upsertSummary(note);
      renderList();
      toast('Новая заметка добавлена в список');
      return;
    }
    let reload = false;
    if (state.filter !== 'all' && state.filter !== normType(note.type)) {
      state.filter = 'all';
      reload = true;
    }
    if (state.scope === 'shared') {
      state.scope = 'all';
      reload = true;
    }
    if (state.query) {
      state.query = '';
      dom.search.value = '';
      reload = true;
    }
    setFilterUI();
    state.openSeq += 1;
    showNote(note);
    if (reload) loadNotes();
    dom.titleInput.focus();
  } catch (err) {
    if (gen !== state.sessionGen) return;
    handleError(err, 'Не удалось создать заметку');
  } finally {
    if (gen === state.sessionGen) {
      state.creating = false;
      buttons.forEach((b) => { b.disabled = false; });
    }
  }
}

dom.newText.addEventListener('click', () => createNote('text'));
dom.newShopping.addEventListener('click', () => createNote('todo'));
dom.emptyNewText.addEventListener('click', () => createNote('text'));
dom.emptyNewShopping.addEventListener('click', () => createNote('todo'));

dom.deleteBtn.addEventListener('click', async () => {
  const note = state.note;
  if (!note || !note.isOwner || dom.deleteBtn.disabled) return;
  const gen = state.sessionGen;
  const name = note.title.trim() || 'Без названия';
  const isTodo = note.type === 'todo';
  const shared = note.shareCount > 0 ? ` ${isTodo ? 'Он' : 'Она'} пропадёт и у пользователей, которым открыт доступ.` : '';
  const ok = await confirmDialog({
    title: isTodo ? 'Удалить список ToDo?' : 'Удалить заметку?',
    message: `«${name}» будет ${isTodo ? 'удалён' : 'удалена'} без возможности восстановления.${shared}`,
    confirmText: 'Удалить',
  });
  if (!ok || gen !== state.sessionGen || state.note !== note) return;
  dom.deleteBtn.disabled = true;
  try {
    if (state.pendingNoteId === note.id) discardPending();
    await state.saveChain; // let an in-flight PATCH finish first
    if (gen !== state.sessionGen) return;
    await api.deleteNote(note.id);
    if (gen !== state.sessionGen) return;
    toast('Удалено');
    removeNoteLocally(note.id);
  } catch (err) {
    if (gen !== state.sessionGen) return;
    if (isNotFound(err)) removeNoteLocally(note.id);
    else handleError(err, 'Не удалось удалить');
  } finally {
    if (gen === state.sessionGen) dom.deleteBtn.disabled = false;
  }
});

/* ------------------------------------------------------------------ *
 * Mobile master-detail
 * ------------------------------------------------------------------ */

function applyView() {
  dom.app.classList.toggle('is-editing', state.mobileView === 'editor');
}

function enterEditorView() {
  if (state.mobileView === 'editor') return;
  state.mobileView = 'editor';
  if (mobileMql.matches && !state.historyPushed) {
    try {
      history.pushState({ notesEditor: true }, '');
      state.historyPushed = true;
    } catch {
      state.historyPushed = false;
    }
  }
  applyView();
}

function setListView() {
  cancelDrag();
  closeGroupMenus({ restoreFocus: false });
  state.mobileView = 'list';
  applyView();
}

function goBackToList() {
  flushSave();
  if (state.historyPushed) {
    history.back(); // popstate finishes the transition
  } else {
    setListView();
    focusActiveCard();
  }
}

function focusActiveCard() {
  if (state.activeId === null) return;
  const card = dom.noteList.querySelector(`.note-card[data-id="${Number(state.activeId)}"]`);
  if (card) card.focus({ preventScroll: false });
}

window.addEventListener('popstate', () => {
  if (state.historyPushed) {
    state.historyPushed = false;
    if (state.mobileView === 'editor') {
      flushSave();
      setListView();
      focusActiveCard();
    }
  }
});

dom.backBtn.addEventListener('click', goBackToList);

/* ------------------------------------------------------------------ *
 * Editor rendering & common header
 * ------------------------------------------------------------------ */

function buildPalette() {
  const buttons = COLORS.map((color) => el('button', {
    type: 'button',
    className: 'swatch',
    role: 'radio',
    dataset: { color },
    title: COLOR_LABELS[color],
    'aria-label': COLOR_LABELS[color],
    'aria-checked': 'false',
    onclick: () => setColor(color),
  }));
  dom.palette.replaceChildren(...buttons);
  dom.palette.addEventListener('keydown', (e) => {
    if (!['ArrowLeft', 'ArrowRight', 'ArrowUp', 'ArrowDown'].includes(e.key) || !state.note || !canEdit()) return;
    e.preventDefault();
    const idx = COLORS.indexOf(state.note.color);
    const step = e.key === 'ArrowLeft' || e.key === 'ArrowUp' ? -1 : 1;
    const next = COLORS[(idx + step + COLORS.length) % COLORS.length];
    setColor(next);
    dom.palette.querySelector(`[data-color="${next}"]`)?.focus();
  });
}

function renderControls() {
  const n = state.note;
  if (!n) return;
  dom.editor.dataset.color = n.color;
  dom.pinBtn.setAttribute('aria-pressed', String(n.pinned));
  dom.pinBtn.title = n.pinned ? 'Открепить' : 'Закрепить';
  dom.pinBtn.setAttribute('aria-label', n.pinned ? 'Открепить заметку' : 'Закрепить заметку');
  for (const sw of dom.palette.children) {
    const checked = sw.dataset.color === n.color;
    sw.setAttribute('aria-checked', String(checked));
    sw.tabIndex = checked ? 0 : -1;
  }
}

/** Applies owner / write / read capabilities to the editor chrome. */
function renderRole() {
  const n = state.note;
  if (!n) return;
  const editable = canEdit();
  const isTodo = n.type === 'todo';
  dom.editor.dataset.role = n.permission;
  dom.titleInput.readOnly = !editable;
  dom.contentInput.readOnly = !editable;
  if (editable) {
    dom.titleInput.placeholder = isTodo ? 'Название списка ToDo…' : 'Название заметки…';
    dom.contentInput.placeholder = 'Начните писать заметку…';
  } else {
    dom.titleInput.placeholder = 'Без названия';
    dom.contentInput.placeholder = 'Заметка пуста';
  }

  dom.ownerPill.hidden = n.isOwner;
  if (!n.isOwner) {
    dom.ownerPill.textContent = `Владелец: ${n.ownerUsername || '—'} · ${n.permission === 'write' ? 'Можно править' : 'Только чтение'}`;
    dom.ownerPill.dataset.perm = n.permission;
  }

  dom.shareBtn.hidden = !n.isOwner;
  dom.shareBtn.textContent = n.shareCount > 0 ? `👥 Поделиться · ${n.shareCount}` : '👥 Поделиться';
  dom.deleteBtn.hidden = !n.isOwner;

  dom.palette.setAttribute('aria-disabled', String(!editable));
  for (const sw of dom.palette.children) sw.disabled = !editable;

  dom.addForm.hidden = !editable;
  if (!editable) {
    hideAddError();
    closeGroupMenu({ restoreFocus: false });
  }
  renderEmptyLabels();
}

function renderMeta() {
  const n = state.note;
  if (!n) return;
  const parts = [];
  if (n.updatedAt) parts.push(`Изменено ${formatWhen(n.updatedAt)}`);
  if (n.createdAt) parts.push(`создано ${formatLong(n.createdAt)}`);
  dom.editorMeta.textContent = parts.join(' · ');
}

function renderEditor() {
  const n = state.note;
  if (!n) return;
  const isTodo = n.type === 'todo';
  dom.emptyState.hidden = true;
  dom.editorLoading.hidden = true;
  dom.editor.hidden = false;
  dom.editor.dataset.type = n.type;
  dom.typeChip.textContent = isTodo ? '✅ ToDo' : '📝 Заметка';
  dom.typeChip.className = `type-chip ${isTodo ? 'shop' : 'text'}`;
  dom.titleInput.value = n.title;
  dom.titleInput.setAttribute('aria-label', isTodo ? 'Название списка ToDo' : 'Название заметки');
  dom.textView.hidden = isTodo;
  dom.shoppingView.hidden = !isTodo;
  renderRole();
  if (isTodo) {
    dom.contentInput.value = '';
    dom.addText.value = '';
    dom.addQty.value = '';
    hideAddError();
    renderGroupPicker();
    renderGroupFilterBar();
    renderItems();
  } else {
    dom.contentInput.value = n.content;
    updateCounter();
  }
  renderControls();
  renderMeta();
  setSaveState('saved');
  dom.editor.scrollTop = 0;
  dom.shoppingView.scrollTop = 0;
}

dom.titleInput.addEventListener('input', () => {
  const n = state.note;
  if (!n || !canEdit()) return;
  n.title = dom.titleInput.value;
  const s = findSummary(n.id);
  if (s) s.title = n.title;
  scheduleListRender();
  queueSave({ title: n.title });
});
dom.titleInput.addEventListener('blur', () => {
  if (state.note && 'title' in state.pending) flushSave();
});
dom.titleInput.addEventListener('keydown', (e) => {
  if (e.key !== 'Enter' || e.isComposing) return;
  e.preventDefault();
  if (!state.note || !canEdit()) return;
  if (state.note.type === 'text') dom.contentInput.focus();
  else dom.addText.focus();
});

function setPinned(pinned) {
  const n = state.note;
  if (!n) return;
  n.pinned = pinned;
  const s = findSummary(n.id);
  if (s) s.pinned = pinned;
  renderControls();
  renderList();
  queueSave({ pinned }, 0);
}
// Pin is personal and allowed for owner, write AND read.
dom.pinBtn.addEventListener('click', () => state.note && setPinned(!state.note.pinned));

function setColor(color) {
  const n = state.note;
  if (!n || !canEdit() || !COLORS.includes(color) || n.color === color) return;
  n.color = color;
  const s = findSummary(n.id);
  if (s) s.color = color;
  renderControls();
  renderList();
  queueSave({ color }, 0);
}

/* ------------------------------------------------------------------ *
 * Text note
 * ------------------------------------------------------------------ */

function updateCounter() {
  const text = dom.contentInput.value;
  const chars = text.length;
  const lines = text === '' ? 0 : text.split('\n').length;
  const words = (text.match(/\S+/g) || []).length;
  dom.counter.textContent =
    `${chars} ${plural(chars, 'символ', 'символа', 'символов')} · ` +
    `${words} ${plural(words, 'слово', 'слова', 'слов')} · ` +
    `${lines} ${plural(lines, 'строка', 'строки', 'строк')}`;
}

dom.contentInput.addEventListener('input', () => {
  const n = state.note;
  if (!n || n.type !== 'text' || !canEdit()) return;
  if (dom.contentInput.value.length > CONTENT_MAX) {
    dom.contentInput.value = dom.contentInput.value.slice(0, CONTENT_MAX);
    toast(`Максимальная длина заметки — ${CONTENT_MAX.toLocaleString('ru-RU')} символов`, 'error');
  }
  n.content = dom.contentInput.value;
  const s = findSummary(n.id);
  if (s) s.content = n.content;
  updateCounter();
  scheduleListRender();
  queueSave({ content: n.content });
});
dom.contentInput.addEventListener('blur', () => {
  if (state.note && 'content' in state.pending) flushSave();
});

/* ------------------------------------------------------------------ *
 * ToDo list & groups
 * ------------------------------------------------------------------ */

function normItem(item) {
  if (!item || typeof item !== 'object') return item;
  if (typeof item.groupKey !== 'string' || !item.groupKey) item.groupKey = 'other';
  return item;
}

function syncNoteGroups(note, src, { preserveForeign = false } = {}) {
  if (!note || note.type !== 'todo') return;
  if (src && Array.isArray(src.groups)) {
    const next = normalizeGroups(src.groups);
    if (preserveForeign && Array.isArray(note.groups)) {
      const seen = new Set(next.map((g) => g.key));
      const usedKeys = new Set((note.items || []).map((i) => i.groupKey || 'other'));
      for (const g of note.groups) {
        if (!g.builtin && !g.isOwner && usedKeys.has(g.key) && !seen.has(g.key)) {
          seen.add(g.key);
          next.push(g);
        }
      }
    }
    note.groups = next;
  } else if (!Array.isArray(note.groups) || note.groups.length === 0) {
    note.groups = normalizeGroups(null);
  }
  const rawRecent = src && Array.isArray(src.recentGroupKeys) ? src.recentGroupKeys : note.recentGroupKeys;
  note.recentGroupKeys = resolveRecentKeys(note.groups, rawRecent);
  if (state.note === note) {
    const valid = new Set(note.groups.map((g) => g.key));
    if (!valid.has(state.addGroupKey)) state.addGroupKey = 'other';
    if (state.groupFilter !== 'all' && !valid.has(state.groupFilter)) state.groupFilter = 'all';
  }
}

function countItemsByGroup(note) {
  const counts = new Map();
  if (!note || !Array.isArray(note.items)) return counts;
  for (const item of note.items) {
    const k = item.groupKey || 'other';
    counts.set(k, (counts.get(k) || 0) + 1);
  }
  return counts;
}

function renderEmptyLabels(allToBuyCount = null, allBoughtCount = null) {
  const n = state.note;
  if (!n || n.type !== 'todo') return;
  const editable = canEdit();
  const totalToBuy = allToBuyCount === null ? n.items.filter((i) => i.status === 'to_buy').length : allToBuyCount;
  const totalBought = allBoughtCount === null ? n.items.filter((i) => i.status === 'bought').length : allBoughtCount;
  if (state.groupFilter !== 'all') {
    const grp = resolveGroup(n.groups, state.groupFilter);
    dom.emptyToBuy.textContent = totalToBuy > 0
      ? `В группе «${grp.name}» пунктов нет`
      : (editable ? 'Список пуст — добавьте первый пункт' : 'Список пуст');
    dom.emptyBought.textContent = totalBought > 0
      ? `В группе «${grp.name}» готовых пунктов нет`
      : (editable ? 'Здесь появятся выполненные пункты. Нажмите →, чтобы перенести пункт.' : 'Пока ничего не выполнено');
  } else {
    dom.emptyToBuy.textContent = editable ? 'Список пуст — добавьте первый пункт' : 'Список пуст';
    dom.emptyBought.textContent = editable
      ? 'Здесь появятся выполненные пункты. Нажмите →, чтобы перенести пункт.'
      : 'Пока ничего не выполнено';
  }
}

function positionPopover(menu, anchor) {
  if (!menu || !anchor || !anchor.isConnected) return false;
  const rect = anchor.getBoundingClientRect();
  const vw = document.documentElement.clientWidth || window.innerWidth;
  const vh = document.documentElement.clientHeight || window.innerHeight;
  if (rect.width === 0 && rect.height === 0) return false;
  if (rect.bottom < 0 || rect.top > vh) return false;
  const width = Math.min(300, Math.max(240, Math.round(rect.width)), Math.max(200, vw - 16));
  const left = Math.max(8, Math.min(rect.left, vw - width - 8));
  const spaceBelow = vh - rect.bottom - 12;
  const spaceAbove = rect.top - 12;
  const placeBelow = spaceBelow >= 230 || spaceBelow >= spaceAbove;
  const avail = Math.max(150, Math.min(380, placeBelow ? spaceBelow : spaceAbove));
  menu.style.width = `${width}px`;
  menu.style.left = `${Math.round(left)}px`;
  menu.style.maxHeight = `${Math.round(avail)}px`;
  if (placeBelow) {
    menu.style.top = `${Math.round(rect.bottom + 4)}px`;
    menu.style.bottom = 'auto';
  } else {
    menu.style.top = 'auto';
    menu.style.bottom = `${Math.round(vh - rect.top + 4)}px`;
  }
  return true;
}

function positionActivePopover() {
  if (state.groupMenu.open) {
    if (!positionPopover(dom.addGroupMenu, state.groupMenu.anchor)) {
      closeGroupMenu({ restoreFocus: false });
    }
  }
  if (state.filterMoreOpen) {
    if (!positionPopover(dom.filterMoreMenu, dom.filterMoreBtn)) {
      closeFilterMoreMenu({ restoreFocus: false });
    }
  }
}

function showNewGroupError(message) {
  dom.newGroupError.textContent = message;
  dom.newGroupError.hidden = false;
  dom.newGroupName.setAttribute('aria-invalid', 'true');
}

function hideNewGroupError() {
  dom.newGroupError.hidden = true;
  dom.newGroupError.textContent = '';
  dom.newGroupName.removeAttribute('aria-invalid');
}

function resetNewGroupForm() {
  dom.newGroupForm.hidden = true;
  dom.newGroupToggle.hidden = false;
  dom.newGroupName.value = '';
  dom.newGroupName.disabled = false;
  dom.newGroupSubmit.disabled = false;
  hideNewGroupError();
}

function closeGroupMenu({ restoreFocus = false } = {}) {
  if (!state.groupMenu.open) return;
  const prevAnchor = state.groupMenu.anchor;
  state.groupMenu = { open: false, seq: state.groupMenu.seq || 0, mode: 'add', anchor: null, itemId: null };
  dom.addGroupMenu.hidden = true;
  dom.addGroupMenu.style.cssText = '';
  resetNewGroupForm();
  if (prevAnchor && prevAnchor.isConnected) prevAnchor.setAttribute('aria-expanded', 'false');
  dom.addGroupBtn.setAttribute('aria-expanded', 'false');
  if (restoreFocus && prevAnchor && prevAnchor.isConnected) prevAnchor.focus({ preventScroll: true });
}

function closeFilterMoreMenu({ restoreFocus = false } = {}) {
  if (!state.filterMoreOpen) return;
  state.filterMoreOpen = false;
  dom.filterMoreMenu.hidden = true;
  dom.filterMoreMenu.style.cssText = '';
  dom.filterMoreBtn.setAttribute('aria-expanded', 'false');
  if (restoreFocus && dom.filterMoreBtn.isConnected) dom.filterMoreBtn.focus({ preventScroll: true });
}

function closeGroupMenus(opts) {
  closeGroupMenu(opts);
  closeFilterMoreMenu(opts);
}

function renderGroupPicker() {
  const n = state.note;
  if (!n || n.type !== 'todo') return;
  syncNoteGroups(n);
  const selected = resolveGroup(n.groups, state.addGroupKey);
  dom.addGroupBtn.replaceChildren(
    createGroupBadge(selected, { size: 22 }),
    el('span', { className: 'grp-select-name', text: selected.name }),
    el('span', { className: 'grp-caret', 'aria-hidden': 'true', text: '▾' }),
  );
  dom.addGroupBtn.title = `Группа: ${selected.name}`;
  dom.addGroupBtn.setAttribute('aria-label', `Группа: ${selected.name}. Изменить`);
  dom.addGroupBtn.setAttribute('aria-expanded', String(state.groupMenu.open && state.groupMenu.mode === 'add'));

  const ae = document.activeElement;
  const focusedKey = ae && dom.addRecentGroups.contains(ae) && ae.dataset ? ae.dataset.groupKey : null;

  const recentButtons = n.recentGroupKeys.map((key) => {
    const grp = resolveGroup(n.groups, key);
    const active = state.addGroupKey === grp.key;
    const btn = el('button', {
      type: 'button',
      className: 'grp-recent-btn',
      title: grp.name,
      'aria-label': `Группа: ${grp.name}`,
      'aria-pressed': String(active),
      dataset: { groupKey: grp.key },
      onclick: (e) => {
        state.addGroupKey = grp.key;
        closeGroupMenu({ restoreFocus: false });
        renderGroupPicker();
        if (e.detail > 0) dom.addText.focus({ preventScroll: true });
      },
    }, createGroupIcon(grp, { size: 22 }));
    btn.style.setProperty('--grp-color', safeHexColor(grp.color));
    return btn;
  });
  dom.addRecentGroups.replaceChildren(...recentButtons);

  if (focusedKey) {
    const btn = dom.addRecentGroups.querySelector(`[data-group-key="${CSS.escape(focusedKey)}"]`);
    if (btn) btn.focus({ preventScroll: true });
  }
}

function renderGroupFilterBar() {
  const n = state.note;
  if (!n || n.type !== 'todo') return;
  syncNoteGroups(n);
  const counts = countItemsByGroup(n);
  const recentKeys = n.recentGroupKeys;
  const recentSet = new Set(recentKeys);

  dom.filterAllBtn.setAttribute('aria-pressed', String(state.groupFilter === 'all'));

  const ae = document.activeElement;
  const focusedKey = ae && dom.filterRecentGroups.contains(ae) && ae.dataset ? ae.dataset.groupKey : null;

  const recentButtons = recentKeys.map((key) => {
    const grp = resolveGroup(n.groups, key);
    const cnt = counts.get(grp.key) || 0;
    const active = state.groupFilter === grp.key;
    const btn = el('button', {
      type: 'button',
      className: 'grp-filter-btn grp-filter-icon',
      title: cnt > 0 ? `${grp.name} (${cnt})` : grp.name,
      'aria-label': `Фильтр: ${grp.name}${cnt > 0 ? `, пунктов: ${cnt}` : ''}`,
      'aria-pressed': String(active),
      dataset: { groupKey: grp.key },
      onclick: () => toggleGroupFilter(grp.key),
    },
    createGroupIcon(grp, { size: 22 }),
    cnt > 0 ? el('span', { className: 'grp-cnt', text: String(cnt) }) : null);
    btn.style.setProperty('--grp-color', safeHexColor(grp.color));
    return btn;
  });
  dom.filterRecentGroups.replaceChildren(...recentButtons);

  if (focusedKey) {
    const btn = dom.filterRecentGroups.querySelector(`[data-group-key="${CSS.escape(focusedKey)}"]`);
    if (btn) btn.focus({ preventScroll: true });
  }

  const remaining = n.groups.filter((g) => !recentSet.has(g.key));
  dom.filterMoreBtn.hidden = remaining.length === 0;
  if (state.groupFilter !== 'all' && !recentSet.has(state.groupFilter)) {
    const activeGrp = resolveGroup(n.groups, state.groupFilter);
    const cnt = counts.get(activeGrp.key) || 0;
    dom.filterMoreBtn.setAttribute('aria-pressed', 'true');
    dom.filterMoreBtn.style.setProperty('--grp-color', safeHexColor(activeGrp.color));
    dom.filterMoreBtn.title = `Фильтр: ${activeGrp.name}`;
    const moreNodes = [
      createGroupIcon(activeGrp, { size: 22 }),
      el('span', { className: 'grp-filter-more-label', text: activeGrp.name }),
      cnt > 0 ? el('span', { className: 'grp-cnt', text: String(cnt) }) : null,
      el('span', { className: 'grp-caret', 'aria-hidden': 'true', text: '▾' }),
    ].filter(Boolean);
    dom.filterMoreBtn.replaceChildren(...moreNodes);
  } else {
    dom.filterMoreBtn.setAttribute('aria-pressed', 'false');
    dom.filterMoreBtn.style.removeProperty('--grp-color');
    dom.filterMoreBtn.title = 'Остальные группы';
    dom.filterMoreBtn.replaceChildren(
      el('span', { className: 'grp-filter-more-label', text: 'Ещё' }),
      el('span', { className: 'grp-caret', 'aria-hidden': 'true', text: '▾' }),
    );
  }
  dom.filterMoreBtn.setAttribute('aria-expanded', String(state.filterMoreOpen));
  if (state.filterMoreOpen) renderFilterMoreList();
}

function toggleGroupFilter(key) {
  const n = state.note;
  if (!n || n.type !== 'todo') return;
  const next = key === 'all' || state.groupFilter === key ? 'all' : key;
  state.groupFilter = next;
  if (next !== 'all' && canEdit()) {
    state.addGroupKey = next;
    renderGroupPicker();
  }
  renderItems();
}

function updateEditGroupButton(btn, groupKey) {
  const n = state.note;
  if (!n || !btn) return;
  const grp = resolveGroup(n.groups, groupKey);
  btn.style.setProperty('--grp-color', safeHexColor(grp.color));
  btn.title = `Группа: ${grp.name}`;
  btn.setAttribute('aria-label', `Изменить группу: ${grp.name}`);
  btn.replaceChildren(
    createGroupIcon(grp, { size: 22 }),
    el('span', { className: 'grp-caret', 'aria-hidden': 'true', text: '▾' }),
  );
}

function renderGroupMenuList() {
  const n = state.note;
  if (!n || n.type !== 'todo') return;
  const selectedKey = state.groupMenu.mode === 'edit' ? (state.editDraft.groupKey || 'other') : (state.addGroupKey || 'other');
  const rows = n.groups.map((grp) => {
    const selected = selectedKey === grp.key;
    const opt = el('button', {
      type: 'button',
      className: 'grp-opt',
      'aria-current': selected ? 'true' : null,
      dataset: { groupKey: grp.key },
      disabled: state.groupBusy,
      onclick: () => selectGroupOption(grp.key),
    },
    createGroupBadge(grp, { size: 24 }),
    el('span', { className: 'grp-opt-name', text: grp.name }),
    selected ? el('span', { className: 'grp-opt-check', 'aria-hidden': 'true', text: '✓' }) : null);
    opt.style.setProperty('--grp-color', safeHexColor(grp.color));

    const del = !grp.builtin && grp.isOwner
      ? el('button', {
        type: 'button',
        className: 'grp-opt-del',
        title: `Удалить группу «${grp.name}»`,
        'aria-label': `Удалить группу «${grp.name}»`,
        disabled: state.groupBusy,
        onclick: (e) => {
          e.stopPropagation();
          deleteCustomGroup(grp);
        },
        text: '×',
      })
      : null;

    return el('li', { className: 'grp-menu-item' }, opt, del);
  });
  dom.addGroupList.replaceChildren(...rows);
  dom.newGroupToggle.disabled = state.groupBusy;
  dom.newGroupName.disabled = state.groupBusy;
  dom.newGroupSubmit.disabled = state.groupBusy;
}

function openGroupMenu(mode, anchor, itemId = null) {
  if (!state.note || state.note.type !== 'todo' || !canEdit()) return;
  if (state.groupMenu.open && state.groupMenu.mode === mode && state.groupMenu.anchor === anchor && state.groupMenu.itemId === itemId) {
    closeGroupMenu({ restoreFocus: true });
    return;
  }
  closeGroupMenu({ restoreFocus: false });
  closeFilterMoreMenu({ restoreFocus: false });
  state.groupMenu = { open: true, seq: (state.groupMenu.seq || 0) + 1, mode, anchor, itemId };
  resetNewGroupForm();
  renderGroupMenuList();
  positionPopover(dom.addGroupMenu, anchor);
  dom.addGroupMenu.hidden = false;
  dom.addGroupList.scrollTop = 0;
  anchor.setAttribute('aria-expanded', 'true');
  const focusOpt = dom.addGroupList.querySelector('.grp-opt[aria-current="true"]')
    || dom.addGroupList.querySelector('.grp-opt');
  if (focusOpt) {
    focusOpt.scrollIntoView({ block: 'nearest' });
    focusOpt.focus({ preventScroll: true });
  }
}

function selectGroupOption(key) {
  const { mode, itemId, anchor } = state.groupMenu;
  if (mode === 'edit' && state.editingItemId === itemId) {
    state.editDraft.groupKey = key;
    if (anchor && anchor.isConnected) updateEditGroupButton(anchor, key);
    closeGroupMenu({ restoreFocus: false });
    const textInput = dom.shoppingView.querySelector(`[data-focus-key="edit-${Number(itemId)}-text"]`);
    if (textInput) textInput.focus({ preventScroll: true });
  } else {
    state.addGroupKey = key;
    closeGroupMenu({ restoreFocus: false });
    renderGroupPicker();
    dom.addText.focus({ preventScroll: true });
  }
}

async function deleteCustomGroup(grp) {
  const note = state.note;
  const gid = customGroupId(grp.key);
  if (!note || !gid || state.groupBusy) return;
  const gen = state.sessionGen;
  const wasEdit = state.groupMenu.open && state.groupMenu.mode === 'edit';
  const editingId = state.editingItemId;
  closeGroupMenu({ restoreFocus: false });
  const ok = await confirmDialog({
    title: 'Удалить группу?',
    message: `Удалить группу «${grp.name}»? Все записи этой группы перейдут в «Прочее».`,
    confirmText: 'Удалить',
    danger: true,
  });
  if (!ok || gen !== state.sessionGen || state.note !== note || state.groupBusy) return;
  state.groupBusy = true;
  markNoteMutated(note);
  if (state.groupMenu.open) renderGroupMenuList();
  await enqueueItemOp(note, async () => {
    if (gen !== state.sessionGen || state.note !== note) {
      if (gen === state.sessionGen) state.groupBusy = false;
      return;
    }
    try {
      const res = await api.deleteGroup(gid);
      if (gen !== state.sessionGen || state.note !== note) return;
      markNoteMutated(note);
      let touched = false;
      const writable = canEdit();
      for (const item of note.items) {
        if (item.groupKey === grp.key) {
          item.groupKey = 'other';
          if (writable && Number.isInteger(item.version) && item.version > 0) {
            const prevVer = resolveChainedVersion(note, item.id, item.version) ?? item.version;
            const nextVer = prevVer + 1;
            item.version = nextVer;
            recordOwnVersionBump(note, item.id, prevVer, nextVer);
          }
          touched = true;
        }
      }
      if (state.editDraft.groupKey === grp.key) state.editDraft.groupKey = 'other';
      syncNoteGroups(note, res, { preserveForeign: true });
      renderGroupPicker();
      renderItems(wasEdit && editingId !== null ? `edit-${editingId}-text` : null);
      if (state.groupMenu.open) {
        renderGroupMenuList();
        positionActivePopover();
      }
      if (touched) refreshActiveNote();
      toast('Группа удалена');
    } catch (err) {
      if (gen !== state.sessionGen) return;
      if (isNotFound(err)) {
        closeGroupMenu({ restoreFocus: false });
        toast('Группа уже удалена — данные обновлены');
        refreshActiveNote();
        return;
      }
      handleError(err, 'Не удалось удалить группу');
    } finally {
      if (gen === state.sessionGen) {
        state.groupBusy = false;
        if (state.groupMenu.open) renderGroupMenuList();
      }
    }
  });
}

function renderFilterMoreList() {
  const n = state.note;
  if (!n || n.type !== 'todo') return;
  const counts = countItemsByGroup(n);
  const recentSet = new Set(n.recentGroupKeys);
  const remaining = n.groups.filter((g) => !recentSet.has(g.key));
  const rows = remaining.map((grp) => {
    const selected = state.groupFilter === grp.key;
    const cnt = counts.get(grp.key) || 0;
    const opt = el('button', {
      type: 'button',
      className: 'grp-opt',
      'aria-current': selected ? 'true' : null,
      dataset: { groupKey: grp.key },
      onclick: () => {
        closeFilterMoreMenu({ restoreFocus: false });
        toggleGroupFilter(grp.key);
      },
    },
    createGroupBadge(grp, { size: 24 }),
    el('span', { className: 'grp-opt-name', text: grp.name }),
    cnt > 0 ? el('span', { className: 'grp-opt-meta', text: String(cnt) }) : null,
    selected ? el('span', { className: 'grp-opt-check', 'aria-hidden': 'true', text: '✓' }) : null);
    opt.style.setProperty('--grp-color', safeHexColor(grp.color));
    return el('li', { className: 'grp-menu-item' }, opt);
  });
  dom.filterMoreList.replaceChildren(...rows);
}

function openFilterMoreMenu() {
  if (!state.note || state.note.type !== 'todo') return;
  if (state.filterMoreOpen) {
    closeFilterMoreMenu({ restoreFocus: true });
    return;
  }
  closeGroupMenu({ restoreFocus: false });
  state.filterMoreOpen = true;
  renderFilterMoreList();
  positionPopover(dom.filterMoreMenu, dom.filterMoreBtn);
  dom.filterMoreMenu.hidden = false;
  dom.filterMoreList.scrollTop = 0;
  dom.filterMoreBtn.setAttribute('aria-expanded', 'true');
  const focusOpt = dom.filterMoreList.querySelector('.grp-opt[aria-current="true"]')
    || dom.filterMoreList.querySelector('.grp-opt');
  if (focusOpt) {
    focusOpt.scrollIntoView({ block: 'nearest' });
    focusOpt.focus({ preventScroll: true });
  }
}

function handlePopoverKeydown(menuEl, listEl, e) {
  if (menuEl.hidden) return;
  if (e.key === 'Tab') {
    const focusables = Array.from(menuEl.querySelectorAll('button:not([disabled]), input:not([disabled])')).filter(
      (node) => !node.hidden && !node.closest('[hidden]'),
    );
    if (focusables.length === 0) return;
    const idx = focusables.indexOf(document.activeElement);
    e.preventDefault();
    const nextIdx = e.shiftKey
      ? (idx <= 0 ? focusables.length - 1 : idx - 1)
      : (idx < 0 || idx >= focusables.length - 1 ? 0 : idx + 1);
    focusables[nextIdx].focus({ preventScroll: true });
    return;
  }
  if (!['ArrowDown', 'ArrowUp', 'Home', 'End'].includes(e.key)) return;
  if (document.activeElement && document.activeElement.tagName === 'INPUT') return;
  const navItems = Array.from(listEl.querySelectorAll('.grp-opt:not([disabled])'));
  if (menuEl === dom.addGroupMenu && !dom.newGroupToggle.hidden && !dom.newGroupToggle.disabled) {
    navItems.push(dom.newGroupToggle);
  }
  if (navItems.length === 0) return;
  e.preventDefault();
  const ae = document.activeElement;
  let idx = navItems.indexOf(ae);
  if (idx < 0 && ae && ae.closest) {
    const rowOpt = ae.closest('.grp-menu-item')?.querySelector('.grp-opt');
    if (rowOpt) idx = navItems.indexOf(rowOpt);
  }
  let nextIdx;
  if (e.key === 'Home') nextIdx = 0;
  else if (e.key === 'End') nextIdx = navItems.length - 1;
  else if (e.key === 'ArrowDown') nextIdx = idx < 0 ? 0 : (idx + 1) % navItems.length;
  else nextIdx = idx <= 0 ? navItems.length - 1 : idx - 1;
  const target = navItems[nextIdx];
  target.scrollIntoView({ block: 'nearest' });
  target.focus({ preventScroll: true });
}

dom.addGroupMenu.addEventListener('keydown', (e) => handlePopoverKeydown(dom.addGroupMenu, dom.addGroupList, e));
dom.filterMoreMenu.addEventListener('keydown', (e) => handlePopoverKeydown(dom.filterMoreMenu, dom.filterMoreList, e));

dom.filterAllBtn.addEventListener('click', () => {
  closeFilterMoreMenu({ restoreFocus: false });
  toggleGroupFilter('all');
});
dom.filterMoreBtn.addEventListener('click', openFilterMoreMenu);
dom.addGroupBtn.addEventListener('click', () => openGroupMenu('add', dom.addGroupBtn));

dom.newGroupToggle.addEventListener('click', () => {
  if (state.groupBusy) return;
  dom.newGroupToggle.hidden = true;
  dom.newGroupForm.hidden = false;
  hideNewGroupError();
  positionActivePopover();
  dom.newGroupName.focus();
});

dom.newGroupName.addEventListener('input', () => {
  if (!dom.newGroupError.hidden) hideNewGroupError();
});

dom.newGroupForm.addEventListener('submit', async (e) => {
  e.preventDefault();
  const note = state.note;
  if (!note || note.type !== 'todo' || !canEdit() || state.groupBusy) return;
  const name = dom.newGroupName.value.trim();
  if (!name) {
    showNewGroupError('Введите название группы');
    dom.newGroupName.focus();
    return;
  }
  if (name.length > GROUP_NAME_MAX) {
    showNewGroupError(`Название — не длиннее ${GROUP_NAME_MAX} символов`);
    dom.newGroupName.focus();
    return;
  }
  if (/[\x00-\x1f\x7f]/.test(name)) {
    showNewGroupError('Название содержит недопустимые символы');
    dom.newGroupName.focus();
    return;
  }
  const gen = state.sessionGen;
  const menuSeq = state.groupMenu.seq;
  const isSameMenu = () => state.groupMenu.open && state.groupMenu.seq === menuSeq && state.note === note;
  state.groupBusy = true;
  markNoteMutated(note);
  hideNewGroupError();
  renderGroupMenuList();
  try {
    const res = await api.createGroup(name, note.id);
    if (gen !== state.sessionGen || state.note !== note) return;
    markNoteMutated(note);
    syncNoteGroups(note, res);
    const createdKey = res.group && typeof res.group.key === 'string' ? res.group.key : 'other';
    const createdName = res.group && typeof res.group.name === 'string' ? res.group.name : name;
    state.groupBusy = false;
    if (isSameMenu()) {
      selectGroupOption(createdKey);
    } else if (state.groupMenu.open) {
      renderGroupMenuList();
    }
    renderGroupPicker();
    renderGroupFilterBar();
    toast(`Группа «${createdName}» создана`);
  } catch (err) {
    if (gen !== state.sessionGen) return;
    if (handleSessionError(err)) return;
    state.groupBusy = false;
    if (isSameMenu()) {
      renderGroupMenuList();
      showNewGroupError((err && err.message) || 'Не удалось создать группу');
      positionActivePopover();
      dom.newGroupName.focus();
      dom.newGroupName.select();
    } else {
      if (state.groupMenu.open) renderGroupMenuList();
      toast((err && err.message) || 'Не удалось создать группу', 'error');
    }
  } finally {
    if (gen === state.sessionGen) state.groupBusy = false;
  }
});

document.addEventListener('pointerdown', (e) => {
  if (state.groupMenu.open) {
    const target = e.target;
    const inMenu = dom.addGroupMenu.contains(target);
    const inAnchor = state.groupMenu.anchor && state.groupMenu.anchor.contains(target);
    if (!inMenu && !inAnchor) {
      const wasEdit = state.groupMenu.mode === 'edit';
      const editId = state.groupMenu.itemId;
      closeGroupMenu({ restoreFocus: false });
      if (wasEdit && state.editingItemId === editId) {
        const editForm = dom.shoppingView.querySelector('.item-edit');
        if (editForm && !editForm.contains(target)) {
          commitEdit(editId, { keepFocus: false });
        }
      }
    }
  }
  if (state.filterMoreOpen) {
    const target = e.target;
    if (!dom.filterMoreMenu.contains(target) && !dom.filterMoreBtn.contains(target)) {
      closeFilterMoreMenu({ restoreFocus: false });
    }
  }
});

document.addEventListener('keydown', (e) => {
  if (e.key !== 'Escape') return;
  if (state.drag) {
    e.preventDefault();
    e.stopPropagation();
    cancelDrag();
    return;
  }
  if (state.groupMenu.open) {
    e.preventDefault();
    e.stopPropagation();
    if (!dom.newGroupForm.hidden && dom.newGroupForm.contains(document.activeElement)) {
      resetNewGroupForm();
      positionActivePopover();
      dom.newGroupToggle.focus({ preventScroll: true });
    } else {
      closeGroupMenu({ restoreFocus: true });
    }
  } else if (state.filterMoreOpen) {
    e.preventDefault();
    e.stopPropagation();
    closeFilterMoreMenu({ restoreFocus: true });
  }
});

window.addEventListener('resize', positionActivePopover);
dom.shoppingView.addEventListener('scroll', positionActivePopover, { passive: true });
dom.listToBuy.addEventListener('scroll', positionActivePopover, { passive: true });
dom.listBought.addEventListener('scroll', positionActivePopover, { passive: true });

function itemsByStatus(status) {
  return state.note.items
    .filter((i) => i.status === status)
    .sort((a, b) => (a.position - b.position) || ((a.id < 0) - (b.id < 0)) || (Math.abs(a.id) - Math.abs(b.id)));
}

function visibleItemsByStatus(status) {
  const all = itemsByStatus(status);
  return state.groupFilter === 'all' ? all : all.filter((i) => (i.groupKey || 'other') === state.groupFilter);
}

/* ------------------------------------------------------------------ *
 * Drag-and-drop & keyboard item reordering (Pointer Events)
 * ------------------------------------------------------------------ */

const SVG_NS = 'http://www.w3.org/2000/svg';
const DRAG_THRESHOLD_PX = 4;
const DRAG_AUTOSCROLL_EDGE = 48;

function createGripIcon() {
  const svg = document.createElementNS(SVG_NS, 'svg');
  svg.setAttribute('viewBox', '0 0 14 14');
  svg.setAttribute('width', '14');
  svg.setAttribute('height', '14');
  svg.setAttribute('fill', 'currentColor');
  svg.setAttribute('aria-hidden', 'true');
  svg.setAttribute('focusable', 'false');
  svg.setAttribute('class', 'drag-grip-svg');
  for (const cy of ['3', '7', '11']) {
    for (const cx of ['4.5', '9.5']) {
      const dot = document.createElementNS(SVG_NS, 'circle');
      dot.setAttribute('cx', cx);
      dot.setAttribute('cy', cy);
      dot.setAttribute('r', '1.3');
      svg.appendChild(dot);
    }
  }
  return svg;
}

function clearDragIndicator(d) {
  if (d && d.indicatorLi) {
    d.indicatorLi.classList.remove('drop-before', 'drop-after');
    d.indicatorLi = null;
    d.indicatorPos = null;
  }
  if (d && d.dropLine) d.dropLine.hidden = true;
}

function cleanupDrag() {
  const d = state.drag;
  if (!d) return null;
  state.drag = null;
  if (d.rafId) cancelAnimationFrame(d.rafId);
  clearDragIndicator(d);
  if (d.sourceLi) d.sourceLi.classList.remove('is-dragging');
  if (d.ghost) d.ghost.remove();
  if (d.dropLine) d.dropLine.remove();
  document.body.classList.remove('item-dragging');
  window.removeEventListener('pointermove', onDragPointerMove);
  window.removeEventListener('pointerup', onDragPointerUp);
  window.removeEventListener('pointercancel', onDragPointerCancel);
  window.removeEventListener('blur', cancelDrag);
  if (d.handle && typeof d.handle.releasePointerCapture === 'function') {
    try {
      if (d.handle.hasPointerCapture && d.handle.hasPointerCapture(d.pointerId)) {
        d.handle.releasePointerCapture(d.pointerId);
      }
    } catch {
      /* ignore synthetic or already-released pointer capture */
    }
  }
  return d;
}

function cancelDrag() {
  const d = cleanupDrag();
  if (d && d.needsRender) renderItems();
}

function updateDragTarget(clientY) {
  const d = state.drag;
  if (!d || !d.active) return;
  const vh = document.documentElement.clientHeight || window.innerHeight;
  if (d.ghost) {
    const top = Math.max(4, Math.min(vh - d.rowHeight - 4, clientY - d.grabOffsetY));
    d.ghost.style.top = `${Math.round(top)}px`;
  }
  const rows = Array.from(d.listEl.children).filter(
    (node) => node.classList.contains('item') && Number(node.dataset.id) > 0,
  );
  if (rows.length < 2) {
    clearDragIndicator(d);
    d.targetIndex = d.sourceIndex;
    return;
  }
  let insertPos = rows.length;
  for (let i = 0; i < rows.length; i += 1) {
    const rect = rows[i].getBoundingClientRect();
    if (clientY < (rect.top + rect.bottom) / 2) {
      insertPos = i;
      break;
    }
  }
  let targetIndex;
  if (insertPos === d.sourceIndex || insertPos === d.sourceIndex + 1) {
    targetIndex = d.sourceIndex;
  } else if (insertPos > d.sourceIndex) {
    targetIndex = insertPos - 1;
  } else {
    targetIndex = insertPos;
  }
  d.targetIndex = targetIndex;

  clearDragIndicator(d);
  if (targetIndex !== d.sourceIndex) {
    const isBefore = insertPos < rows.length;
    const targetRow = isBefore ? rows[insertPos] : rows[rows.length - 1];
    targetRow.classList.add(isBefore ? 'drop-before' : 'drop-after');
    d.indicatorLi = targetRow;
    d.indicatorPos = isBefore ? 'before' : 'after';
    if (d.dropLine) {
      const rr = targetRow.getBoundingClientRect();
      const lr = d.listEl.getBoundingClientRect();
      const minY = Math.max(4, lr.top);
      const maxY = Math.min(vh - 4, lr.bottom);
      const rawY = isBefore ? rr.top : rr.bottom;
      const clampedY = Math.max(minY, Math.min(maxY, rawY));
      d.dropLine.style.left = `${Math.round(rr.left + 4)}px`;
      d.dropLine.style.width = `${Math.max(24, Math.round(rr.width - 8))}px`;
      d.dropLine.style.top = `${Math.round(clampedY - 1.5)}px`;
      d.dropLine.hidden = false;
    }
  }
}

function findDragScrollContainer(listEl) {
  if (listEl && listEl.scrollHeight > listEl.clientHeight + 1) return listEl;
  if (dom.shoppingView && dom.shoppingView.scrollHeight > dom.shoppingView.clientHeight + 1) return dom.shoppingView;
  return null;
}

function scheduleDragAutoScroll() {
  const d = state.drag;
  if (!d || !d.active) return;
  const step = () => {
    const cur = state.drag;
    if (!cur || !cur.active) return;
    const scroller = findDragScrollContainer(cur.listEl);
    if (scroller) {
      const vh = document.documentElement.clientHeight || window.innerHeight;
      const sr = scroller.getBoundingClientRect();
      const topBound = Math.max(0, sr.top);
      const botBound = Math.min(vh, sr.bottom);
      let delta = 0;
      if (cur.lastY < topBound + DRAG_AUTOSCROLL_EDGE) {
        const ratio = Math.min(1, Math.max(0, (topBound + DRAG_AUTOSCROLL_EDGE - cur.lastY) / DRAG_AUTOSCROLL_EDGE));
        delta = -Math.round(4 + 10 * ratio);
      } else if (cur.lastY > botBound - DRAG_AUTOSCROLL_EDGE) {
        const ratio = Math.min(1, Math.max(0, (cur.lastY - (botBound - DRAG_AUTOSCROLL_EDGE)) / DRAG_AUTOSCROLL_EDGE));
        delta = Math.round(4 + 10 * ratio);
      }
      if (delta !== 0) {
        const prevTop = scroller.scrollTop;
        scroller.scrollTop += delta;
        if (scroller.scrollTop !== prevTop) updateDragTarget(cur.lastY);
      }
    }
    cur.rafId = requestAnimationFrame(step);
  };
  d.rafId = requestAnimationFrame(step);
}

function activateDrag(d, clientY) {
  d.active = true;
  closeGroupMenus({ restoreFocus: false });
  const ghost = d.sourceLi.cloneNode(true);
  ghost.classList.remove('is-dragging', 'flash', 'drop-before', 'drop-after');
  ghost.classList.add('drag-ghost');
  ghost.setAttribute('aria-hidden', 'true');
  ghost.removeAttribute('data-id');
  for (const node of ghost.querySelectorAll('[data-focus-key]')) node.removeAttribute('data-focus-key');
  const vh = document.documentElement.clientHeight || window.innerHeight;
  const top = Math.max(4, Math.min(vh - d.rowHeight - 4, clientY - d.grabOffsetY));
  ghost.style.position = 'fixed';
  ghost.style.left = `${Math.round(d.rowLeft)}px`;
  ghost.style.top = `${Math.round(top)}px`;
  ghost.style.width = `${Math.round(d.rowWidth)}px`;
  ghost.style.minHeight = `${Math.round(d.rowHeight)}px`;
  ghost.style.zIndex = '70';
  document.body.appendChild(ghost);
  d.ghost = ghost;
  const dropLine = el('div', { className: 'drag-drop-line', 'aria-hidden': 'true', hidden: true });
  document.body.appendChild(dropLine);
  d.dropLine = dropLine;
  d.sourceLi.classList.add('is-dragging');
  document.body.classList.add('item-dragging');
  updateDragTarget(clientY);
  scheduleDragAutoScroll();
}

function onDragPointerMove(e) {
  const d = state.drag;
  if (!d || e.pointerId !== d.pointerId) return;
  d.lastY = e.clientY;
  if (!d.active) {
    if (Math.abs(e.clientY - d.startY) < DRAG_THRESHOLD_PX) return;
    activateDrag(d, e.clientY);
  }
  if (e.cancelable) e.preventDefault();
  updateDragTarget(e.clientY);
}

function onDragPointerCancel(e) {
  const d = state.drag;
  if (!d || e.pointerId !== d.pointerId) return;
  cancelDrag();
}

function onDragPointerUp(e) {
  const d = state.drag;
  if (!d || e.pointerId !== d.pointerId) return;
  if (d.active) updateDragTarget(e.clientY);
  const { noteId, itemId, status, visibleIds, sourceIndex, targetIndex, active, needsRender } = d;
  cleanupDrag();
  if (!active || targetIndex === sourceIndex) {
    if (needsRender) renderItems();
    return;
  }
  if (!state.note || state.note.id !== noteId) return;
  const nextIds = [...visibleIds];
  const [moved] = nextIds.splice(sourceIndex, 1);
  nextIds.splice(targetIndex, 0, moved);
  const liveIds = visibleItemsByStatus(status).filter((x) => x.id > 0).map((x) => x.id);
  const liveSet = new Set(liveIds);
  if (!liveSet.has(itemId) || liveIds.length < 2) {
    if (needsRender) renderItems();
    return;
  }
  const validNextIds = nextIds.filter((id) => liveSet.has(id));
  for (const id of liveIds) {
    if (!validNextIds.includes(id)) validNextIds.push(id);
  }
  const orderChanged = validNextIds.length === liveIds.length
    && validNextIds.some((id, idx) => id !== liveIds[idx]);
  if (!orderChanged) {
    if (needsRender) renderItems();
    return;
  }
  commitReorder(status, validNextIds);
}

function onDragHandlePointerDown(e, item, status, handle, li) {
  if (e.pointerType === 'mouse' && e.button !== 0) return;
  if (!e.isPrimary || handle.disabled || state.drag || !state.note || !canEdit() || state.note.bulkBusy) return;
  if (state.editingItemId !== null) {
    commitEdit(state.editingItemId, { keepFocus: false });
    return;
  }
  const visible = visibleItemsByStatus(status).filter((x) => x.id > 0);
  const sourceIndex = visible.findIndex((x) => x.id === item.id);
  if (sourceIndex < 0 || visible.length < 2) return;

  const listEl = status === 'bought' ? dom.listBought : dom.listToBuy;
  const rowRect = li.getBoundingClientRect();
  state.drag = {
    noteId: state.note.id,
    itemId: item.id,
    status,
    pointerId: e.pointerId,
    handle,
    sourceLi: li,
    listEl,
    startY: e.clientY,
    lastY: e.clientY,
    grabOffsetY: e.clientY - rowRect.top,
    rowLeft: rowRect.left,
    rowWidth: rowRect.width,
    rowHeight: rowRect.height,
    visibleIds: visible.map((x) => x.id),
    sourceIndex,
    targetIndex: sourceIndex,
    active: false,
    ghost: null,
    dropLine: null,
    indicatorLi: null,
    indicatorPos: null,
    rafId: 0,
  };
  if (typeof handle.setPointerCapture === 'function') {
    try {
      handle.setPointerCapture(e.pointerId);
    } catch {
      /* synthetic PointerEvent without active pointer */
    }
  }
  window.addEventListener('pointermove', onDragPointerMove, { passive: false });
  window.addEventListener('pointerup', onDragPointerUp);
  window.addEventListener('pointercancel', onDragPointerCancel);
  window.addEventListener('blur', cancelDrag);
}

function onDragHandleKeyDown(e, item, status, handle) {
  if (e.key !== 'ArrowUp' && e.key !== 'ArrowDown') return;
  if (handle.disabled || state.drag || !state.note || !canEdit() || state.note.bulkBusy) return;
  e.preventDefault();
  const visible = visibleItemsByStatus(status).filter((x) => x.id > 0);
  const idx = visible.findIndex((x) => x.id === item.id);
  const nextIdx = e.key === 'ArrowUp' ? idx - 1 : idx + 1;
  if (idx < 0 || nextIdx < 0 || nextIdx >= visible.length) return;
  const ids = visible.map((x) => x.id);
  [ids[idx], ids[nextIdx]] = [ids[nextIdx], ids[idx]];
  commitReorder(status, ids, { preferFocusKey: `drag-${item.id}` });
}

async function commitReorder(status, newVisibleIds, { preferFocusKey = null } = {}) {
  const note = state.note;
  if (!note || note.type !== 'todo' || !canEdit() || note.bulkBusy) return;
  if (!Array.isArray(newVisibleIds) || newVisibleIds.length < 2) return;

  // Optimistic slot-replacement matching server POST /api/notes/:id/items/reorder.
  const col = itemsByStatus(status);
  const targetSet = new Set(newVisibleIds);
  const prevOrderPairs = col
    .filter((i) => targetSet.has(i.id))
    .map((i) => [i.id, Number.isInteger(i.version) && i.version > 0 ? i.version : null]);
  const byId = new Map(col.map((i) => [i.id, i]));
  let ptr = 0;
  const reordered = col
    .map((i) => (targetSet.has(i.id) ? byId.get(newVisibleIds[ptr++]) : i))
    .filter(Boolean);
  reordered.forEach((it, idx) => {
    it.position = (idx + 1) * 1000;
  });

  note.reorderSeq = (note.reorderSeq || 0) + 1;
  const mySeq = note.reorderSeq;
  renderItems(preferFocusKey);

  const gen = state.sessionGen;
  await enqueueItemOp(note, async () => {
    if (gen !== state.sessionGen) return;
    try {
      const expectedOrder = prevOrderPairs
        .map(([id, baseVer]) => {
          const v = resolveChainedVersion(note, id, baseVer);
          return v !== null ? [id, v] : null;
        })
        .filter(Boolean);
      if (expectedOrder.length !== newVisibleIds.length) {
        if (state.note === note) refreshActiveNote();
        return;
      }
      const res = await api.reorderItems(note.id, status, newVisibleIds, expectedOrder);
      if (gen !== state.sessionGen) return;
      if (Array.isArray(res.items)) {
        const resById = new Map(res.items.map((it) => [it.id, it]));
        for (const [id, sentVer] of expectedOrder) {
          const updated = resById.get(id);
          if (updated && Number.isInteger(updated.version) && updated.version > sentVer) {
            recordOwnVersionBump(note, id, sentVer, updated.version);
          }
        }
        if (state.note === note) {
          if (mySeq === note.reorderSeq) applyServerItems(note, res.items);
          else mergeServerItemVersions(note, res.items);
        }
      }
      if (state.note === note) touchNote(new Date().toISOString());
    } catch (err) {
      if (gen !== state.sessionGen) return;
      if (handleSessionError(err)) return;
      if (state.note !== note) {
        handleError(err, 'Не удалось изменить порядок');
        return;
      }
      if ((err instanceof ApiError && err.status === 409 && (err.code === 'REORDER_CONFLICT' || err.code === 'VERSION_CONFLICT')) || isNotFound(err)) {
        toast('Список изменился — данные обновлены', 'error');
        refreshActiveNote();
        return;
      }
      if (isForbidden(err)) {
        toast(err.message || 'Доступ только для чтения', 'error');
        refreshActiveNote();
        return;
      }
      handleError(err, 'Не удалось изменить порядок');
      refreshActiveNote();
    } finally {
      if (gen === state.sessionGen && state.note === note && mySeq === note.reorderSeq) {
        if (state.drag) state.drag.needsRender = true;
        else renderItems();
      }
    }
  });
}

function syncStats() {
  const n = state.note;
  if (!n || n.type !== 'todo') return;
  let toBuy = 0;
  let bought = 0;
  for (const i of n.items) {
    if (i.status === 'bought') bought += 1;
    else toBuy += 1;
  }
  n.stats = { toBuyCount: toBuy, boughtCount: bought };
  const s = findSummary(n.id);
  if (s) s.stats = { ...n.stats };
  scheduleListRender();
}

function touchNote(updatedAt) {
  const n = state.note;
  if (!n || !updatedAt) return;
  const t = parseDate(updatedAt);
  const cur = parseDate(n.updatedAt);
  if (t && (!cur || t > cur)) {
    n.updatedAt = updatedAt;
    const s = findSummary(n.id);
    if (s) s.updatedAt = updatedAt;
    renderMeta();
  }
}

function nextPosition(status) {
  let max = 0;
  for (const i of state.note.items) {
    if (i.status === status && Number.isFinite(i.position) && i.position > max) max = i.position;
  }
  return max + 1;
}

let flashTimer = null;
function clearFlash() {
  clearTimeout(flashTimer);
  flashTimer = null;
  state.flashItemIds = new Set();
}

function triggerFlash(...ids) {
  const next = new Set(ids.filter((v) => typeof v === 'number'));
  state.flashItemIds = next;
  clearTimeout(flashTimer);
  flashTimer = setTimeout(() => {
    if (state.flashItemIds === next) state.flashItemIds = new Set();
  }, 950);
}

function recordOwnVersionBump(note, id, fromVer, toVer) {
  if (!note || !Number.isInteger(fromVer) || !Number.isInteger(toVer) || toVer <= fromVer) return;
  if (!note.ownVersionBumps) note.ownVersionBumps = new Map();
  let chain = note.ownVersionBumps.get(id);
  if (!chain) {
    chain = new Map();
    note.ownVersionBumps.set(id, chain);
  }
  chain.set(fromVer, toVer);
}

function resolveChainedVersion(note, id, baseVer) {
  if (!Number.isInteger(baseVer) || baseVer <= 0) return null;
  const chain = note && note.ownVersionBumps && note.ownVersionBumps.get(id);
  let v = baseVer;
  const seen = new Set();
  while (chain && chain.has(v) && !seen.has(v)) {
    seen.add(v);
    v = chain.get(v);
  }
  return v;
}

function recordPatchItemVersionBumps(note, id, expectedVersion, res) {
  if (!note || !res) return;
  const resItems = Array.isArray(res.items) ? res.items : null;
  if (expectedVersion !== null) {
    const updatedSelf = (res.item && res.item.id === id)
      ? res.item
      : (resItems ? resItems.find((it) => it && it.id === id) : null);
    if (updatedSelf && Number.isInteger(updatedSelf.version) && updatedSelf.version > expectedVersion) {
      recordOwnVersionBump(note, id, expectedVersion, updatedSelf.version);
    }
  }
  // Track merges into an existing target row or updated remainder row whose version also bumped.
  const extraTargets = [];
  if (res.item && res.item.id !== id && Number.isInteger(res.item.version)) extraTargets.push(res.item);
  if (typeof res.remainderItemId === 'number' && res.remainderItemId !== id && resItems) {
    const rem = resItems.find((it) => it && it.id === res.remainderItemId);
    if (rem && Number.isInteger(rem.version)) extraTargets.push(rem);
  }
  for (const target of extraTargets) {
    const local = note.items.find((it) => it.id === target.id);
    const prevVer = local ? resolveChainedVersion(note, target.id, local.version) : null;
    if (prevVer !== null && target.version > prevVer) {
      recordOwnVersionBump(note, target.id, prevVer, target.version);
    }
  }
}

function enqueueItemOp(note, task, { mutate = true } = {}) {
  if (mutate) markNoteMutated(note);
  note.pendingOpCount = (note.pendingOpCount || 0) + 1;
  const prev = note.itemChain || Promise.resolve();
  const wrapped = async () => {
    if (mutate) markNoteMutated(note);
    try {
      return await task();
    } finally {
      note.pendingOpCount = Math.max(0, (note.pendingOpCount || 1) - 1);
      if (note.pendingOpCount === 0 && note.ownVersionBumps) note.ownVersionBumps.clear();
      if (mutate) markNoteMutated(note);
    }
  };
  const next = prev.then(wrapped, wrapped);
  note.itemChain = next.catch(() => {});
  return next;
}

function mergeServerItemVersions(note, serverItems) {
  if (!Array.isArray(serverItems)) return;
  const byId = new Map(note.items.map((i) => [i.id, i]));
  for (const raw of serverItems) {
    if (!raw || typeof raw.id !== 'number') continue;
    if (state.note === note && state.busyItems.has(raw.id)) continue;
    const local = byId.get(raw.id);
    if (!local) continue;
    if (Number.isInteger(raw.version) && raw.version > 0) local.version = raw.version;
    if (raw.updatedAt) local.updatedAt = raw.updatedAt;
  }
}

function applyServerItems(note, serverItems) {
  if (!Array.isArray(serverItems)) return;
  const normalized = serverItems.map(normItem);
  const temps = note.items.filter((i) => i.id < 0);
  const hasBusy = state.note === note && state.busyItems.size > 0;
  if (!hasBusy) {
    note.items = [...normalized, ...temps];
  } else {
    // Preserve optimistic local state AND base version for rows still in flight:
    // never overwrite a busy row's version from a server snapshot that may contain colleague edits.
    const localById = new Map(note.items.map((i) => [i.id, i]));
    const merged = [];
    for (const sItem of normalized) {
      if (state.busyItems.has(sItem.id)) {
        const local = localById.get(sItem.id);
        if (local) merged.push(local);
      } else {
        merged.push(sItem);
      }
    }
    note.items = [...merged, ...temps];
  }
  if (state.note === note && state.editingItemId !== null && !findItem(state.editingItemId)) state.editingItemId = null;
  if (state.note === note) syncStats();
}

function applyPatchItemResponse(note, origId, res, { origWasBought = false } = {}) {
  if (Array.isArray(res.items)) {
    applyServerItems(note, res.items);
  } else if (res.item) {
    replaceItem(res.item);
  }
  if (Array.isArray(res.groups) || Array.isArray(res.recentGroupKeys)) {
    syncNoteGroups(note, res);
    if (state.note === note) renderGroupPicker();
  }
  if (typeof res.remainderItemId === 'number') {
    const returnedAll = origWasBought && res.item && res.item.status === 'to_buy';
    const flashIds = [res.remainderItemId];
    if (!returnedAll && res.item && typeof res.item.id === 'number' && res.item.id !== res.remainderItemId) {
      flashIds.push(res.item.id);
    }
    triggerFlash(...flashIds);
    const rem = findItem(res.remainderItemId);
    if (returnedAll) {
      toast(rem && rem.quantity ? `Возвращено в «Сделать»: ${rem.quantity}` : 'Возвращено в «Сделать»');
    } else if (rem && rem.quantity) {
      toast(`Остаток в «Сделать»: ${rem.quantity}`);
    }
  } else if (res.item && res.item.id !== origId) {
    triggerFlash(res.item.id);
  }
  if (res.item && res.item.updatedAt) touchNote(res.item.updatedAt);
}

function renderItems(preferFocusKey = null) {
  const n = state.note;
  if (!n || n.type !== 'todo') return;
  if (state.drag) {
    if (state.drag.active) {
      state.drag.needsRender = true;
      return;
    }
    cancelDrag();
  }
  const editable = canEdit();

  const active = document.activeElement;
  const inLists = active && (dom.listToBuy.contains(active) || dom.listBought.contains(active));
  const focusKey = preferFocusKey || (inLists && active.dataset ? active.dataset.focusKey : null);
  const caret = inLists && active.tagName === 'INPUT' ? active.selectionStart : null;

  const allToBuy = itemsByStatus('to_buy');
  const allBought = itemsByStatus('bought');
  const filtered = state.groupFilter !== 'all';
  const toBuy = filtered ? allToBuy.filter((i) => (i.groupKey || 'other') === state.groupFilter) : allToBuy;
  const bought = filtered ? allBought.filter((i) => (i.groupKey || 'other') === state.groupFilter) : allBought;
  const movableToBuy = toBuy.filter((i) => i.id > 0).length;
  const movableBought = bought.filter((i) => i.id > 0).length;

  dom.listToBuy.replaceChildren(...toBuy.map((item, idx) => renderItemRow(item, idx, movableToBuy)));
  dom.listBought.replaceChildren(...bought.map((item, idx) => renderItemRow(item, idx, movableBought)));

  dom.countToBuy.textContent = filtered ? `${toBuy.length}/${allToBuy.length}` : String(allToBuy.length);
  dom.countBought.textContent = filtered ? `${bought.length}/${allBought.length}` : String(allBought.length);
  renderEmptyLabels(allToBuy.length, allBought.length);
  dom.emptyToBuy.hidden = toBuy.length > 0;
  dom.emptyBought.hidden = bought.length > 0;
  const bulkBusy = Boolean(n.bulkBusy);
  dom.allBought.hidden = !editable || filtered || allToBuy.length === 0;
  dom.boughtActions.hidden = !editable || filtered || allBought.length === 0;
  dom.allBought.disabled = bulkBusy;
  dom.restoreAll.disabled = bulkBusy;
  dom.clearBought.disabled = bulkBusy;
  renderGroupFilterBar();

  if (focusKey && (inLists || preferFocusKey)) {
    const target = dom.shoppingView.querySelector(`[data-focus-key="${CSS.escape(focusKey)}"]`);
    if (target) {
      target.focus({ preventScroll: true });
      if (caret !== null && target.tagName === 'INPUT') {
        const pos = Math.min(caret, target.value.length);
        target.setSelectionRange(pos, pos);
      }
    } else if (preferFocusKey === 'add-text' && editable) {
      dom.addText.focus({ preventScroll: true });
    }
  }
}

function renderItemRow(item, index, movableCount = 0) {
  const isTemp = item.id < 0;
  const busy = isTemp || state.busyItems.has(item.id);
  const bought = item.status === 'bought';
  const grp = resolveGroup(state.note?.groups, item.groupKey);
  const num = el('span', { className: 'item-num', text: String(index + 1) });
  const badge = createGroupBadge(grp, { size: 24, showTitle: true });
  const li = el('li', {
    className: `item${bought ? ' bought' : ''}${busy ? ' busy' : ''}${state.flashItemIds.has(item.id) ? ' flash' : ''}`,
    dataset: { id: String(item.id), group: grp.key },
    'aria-busy': busy ? 'true' : null,
  });

  if (!canEdit()) {
    li.classList.add('readonly');
    li.append(num, el('span', { className: 'item-label static' },
      badge,
      el('span', { className: 'item-body' },
        el('span', { className: 'item-text', text: item.text }),
        item.quantity ? el('span', { className: 'qty', text: item.quantity }) : null)));
    return li;
  }

  if (state.editingItemId === item.id) {
    li.classList.add('editing');
    li.append(num, renderEditForm(item));
    return li;
  }

  const canDrag = !busy && !isTemp && !state.note?.bulkBusy && movableCount >= 2;
  const dragHandle = el('button', {
    type: 'button',
    className: 'drag-handle',
    disabled: !canDrag,
    title: 'Перетащить на другую позицию',
    'aria-label': `Переместить «${item.text}» (перетащите или используйте стрелки вверх/вниз)`,
    dataset: { focusKey: `drag-${item.id}` },
  }, createGripIcon());
  const colStatus = bought ? 'bought' : 'to_buy';
  dragHandle.addEventListener('pointerdown', (e) => onDragHandlePointerDown(e, item, colStatus, dragHandle, li));
  dragHandle.addEventListener('keydown', (e) => onDragHandleKeyDown(e, item, colStatus, dragHandle));

  const qtyBadge = item.quantity
    ? el('span', {
      className: 'qty editable',
      title: bought
        ? 'Изменить количество (остаток или 0 вернётся в «Сделать»)'
        : 'Изменить количество',
      text: item.quantity,
    })
    : null;

  const label = el('button', {
    type: 'button',
    className: 'item-label',
    title: `${grp.name} · Нажмите, чтобы изменить`,
    'aria-label': `${index + 1}. ${item.text}${item.quantity ? `, ${item.quantity}` : ''}, группа ${grp.name}. Изменить`,
    dataset: { focusKey: `edit-${item.id}` },
    onclick: (e) => startEdit(item.id, e.target && e.target.closest('.qty') ? 'qty' : 'text'),
  },
  badge,
  el('span', { className: 'item-body' },
    el('span', { className: 'item-text', text: item.text }),
    qtyBadge));

  const del = el('button', {
    type: 'button',
    className: 'item-btn del-btn',
    title: 'Удалить',
    'aria-label': `Удалить «${item.text}»`,
    dataset: { focusKey: `del-${item.id}` },
    onclick: () => deleteItem(item.id),
    text: '×',
  });

  if (bought) {
    const back = el('button', {
      type: 'button',
      className: 'item-btn move-btn back',
      title: 'Вернуть в Сделать',
      'aria-label': `Вернуть «${item.text}» в Сделать`,
      dataset: { focusKey: `ret-${item.id}` },
      onclick: () => moveItem(item.id, 'to_buy'),
    }, el('span', { className: 'arrow', 'aria-hidden': 'true', text: '←' }));
    li.append(dragHandle, back, num, label, del);
  } else {
    const fwd = el('button', {
      type: 'button',
      className: 'item-btn move-btn fwd',
      title: 'Перенести в Готово',
      'aria-label': `Перенести «${item.text}» в Готово`,
      dataset: { focusKey: `move-${item.id}` },
      onclick: () => onMoveToDoneClick(item.id),
    }, el('span', { className: 'arrow', 'aria-hidden': 'true', text: '→' }));
    li.append(dragHandle, num, label, del, fwd);
  }
  return li;
}

function renderEditForm(item) {
  const id = item.id;
  const grpBtn = el('button', {
    type: 'button',
    className: 'grp-edit-btn',
    'aria-haspopup': 'dialog',
    'aria-expanded': 'false',
    dataset: { focusKey: `edit-${id}-grp` },
    onclick: () => openGroupMenu('edit', grpBtn, id),
  });
  updateEditGroupButton(grpBtn, state.editDraft.groupKey || item.groupKey || 'other');

  const textInput = el('input', {
    type: 'text',
    className: 'input sm',
    maxlength: String(ITEM_TEXT_MAX),
    value: state.editDraft.text,
    'aria-label': 'Название пункта',
    autocomplete: 'off',
    dataset: { focusKey: `edit-${id}-text` },
  });
  const qtyInput = el('input', {
    type: 'text',
    className: 'input sm qty-input',
    maxlength: String(ITEM_QTY_MAX),
    value: state.editDraft.quantity,
    placeholder: 'Кол-во',
    'aria-label': 'Количество',
    autocomplete: 'off',
    dataset: { focusKey: `edit-${id}-qty` },
  });
  textInput.addEventListener('input', () => { state.editDraft.text = textInput.value; });
  qtyInput.addEventListener('input', () => { state.editDraft.quantity = qtyInput.value; });

  const form = el('form', { className: 'item-edit', novalidate: true },
    grpBtn,
    textInput,
    qtyInput,
    el('button', { type: 'submit', className: 'item-btn ok-btn', title: 'Сохранить (Enter)', 'aria-label': 'Сохранить', text: '✓' }),
    el('button', {
      type: 'button',
      className: 'item-btn',
      title: 'Отмена (Esc)',
      'aria-label': 'Отменить изменения',
      text: '✕',
      onclick: () => cancelEdit(),
    }));

  form.addEventListener('submit', (e) => {
    e.preventDefault();
    commitEdit(id);
  });
  form.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') {
      if (state.groupMenu.open) return;
      e.preventDefault();
      e.stopPropagation();
      cancelEdit();
    }
  });
  form.addEventListener('focusout', () => {
    setTimeout(() => {
      if (!form.isConnected || state.editingItemId !== id) return;
      const ae = document.activeElement;
      if (form.contains(ae)) return;
      if (state.groupMenu.open && state.groupMenu.mode === 'edit' && state.groupMenu.itemId === id) return;
      if (ae && dom.addGroupMenu.contains(ae)) return;
      if (dom.dialog.open) return;
      commitEdit(id, { keepFocus: false });
    }, 0);
  });
  return form;
}

function findItem(id) {
  return state.note ? state.note.items.find((i) => i.id === id) || null : null;
}

function startEdit(id, focusField = 'text') {
  const item = findItem(id);
  if (!item || item.id < 0 || !canEdit() || state.busyItems.has(id) || state.note.bulkBusy) return;
  if (state.editingItemId !== null && state.editingItemId !== id) commitEdit(state.editingItemId, { keepFocus: false });
  closeGroupMenu({ restoreFocus: false });
  state.editingItemId = id;
  state.editDraft = { text: item.text, quantity: item.quantity || '', groupKey: item.groupKey || 'other' };
  const key = focusField === 'qty' ? `edit-${id}-qty` : `edit-${id}-text`;
  renderItems(key);
  const input = dom.shoppingView.querySelector(`[data-focus-key="${CSS.escape(key)}"]`);
  if (input) input.select();
}

function cancelEdit() {
  const id = state.editingItemId;
  if (id === null) return;
  closeGroupMenu({ restoreFocus: false });
  state.editingItemId = null;
  renderItems(`edit-${id}`);
}

/** Shared failure path for item mutations. */
function handleItemError(err, fallback) {
  if (handleSessionError(err)) return;
  if (isVersionConflict(err)) {
    toast(err.message || 'Пункт уже изменился — данные обновлены', 'error');
    refreshActiveNote();
    return;
  }
  if (isForbidden(err) || isNotFound(err)) {
    toast(isNotFound(err) ? 'Список изменился — данные обновлены' : (err.message || 'Доступ только для чтения'), 'error');
    refreshActiveNote();
    return;
  }
  toast((err && err.message) || fallback, 'error');
}

async function commitEdit(id, { keepFocus = true } = {}) {
  const note = state.note;
  const item = findItem(id);
  if (!note || !item || state.editingItemId !== id) return;
  const text = state.editDraft.text.trim();
  const quantity = state.editDraft.quantity.trim();
  if (!text) {
    toast('Название пункта не может быть пустым', 'error');
    if (keepFocus) {
      renderItems(`edit-${id}-text`);
    } else {
      state.editingItemId = null;
      renderItems();
    }
    return;
  }
  const nonPos = quantity ? classifyNonPositiveQty(quantity) : null;
  if (nonPos === 'negative' || (nonPos === 'zero' && item.status === 'to_buy')) {
    toast('Количество должно быть больше 0', 'error');
    if (keepFocus) {
      const key = `edit-${id}-qty`;
      renderItems(key);
      const input = dom.shoppingView.querySelector(`[data-focus-key="${CSS.escape(key)}"]`);
      if (input) input.select();
    } else {
      state.editingItemId = null;
      renderItems();
    }
    return;
  }
  if (state.groupMenu.open && state.groupMenu.mode === 'edit' && state.groupMenu.itemId === id) {
    closeGroupMenu({ restoreFocus: false });
  }
  state.editingItemId = null;
  const groupKey = state.editDraft.groupKey || 'other';
  const fields = {};
  if (text !== item.text) fields.text = text.slice(0, ITEM_TEXT_MAX);
  if (quantity !== (item.quantity || '')) fields.quantity = quantity.slice(0, ITEM_QTY_MAX);
  if (groupKey !== (item.groupKey || 'other')) fields.groupKey = groupKey;
  if (Object.keys(fields).length === 0 || state.busyItems.has(id)) {
    renderItems(keepFocus ? `edit-${id}` : null);
    return;
  }
  const gen = state.sessionGen;
  const baseVer = Number.isInteger(item.version) && item.version > 0 ? item.version : null;
  const origWasBought = item.status === 'bought';
  const zeroReturn = origWasBought && nonPos === 'zero';
  const prev = { text: item.text, quantity: item.quantity, groupKey: item.groupKey || 'other' };
  if (!zeroReturn) Object.assign(item, fields);
  state.busyItems.add(id);
  renderItems(!zeroReturn && keepFocus ? `edit-${id}` : null);
  await enqueueItemOp(note, async () => {
    if (gen !== state.sessionGen) return;
    try {
      const expectedVersion = resolveChainedVersion(note, id, baseVer);
      const payload = expectedVersion !== null ? { ...fields, expectedVersion } : fields;
      const res = await api.patchItem(note.id, id, payload);
      if (gen !== state.sessionGen) return;
      recordPatchItemVersionBumps(note, id, expectedVersion, res);
      if (state.note !== note) return;
      state.busyItems.delete(id);
      applyPatchItemResponse(note, id, res, { origWasBought });
      if ('groupKey' in fields && state.groupFilter !== 'all' && fields.groupKey !== state.groupFilter) {
        const movedGrp = resolveGroup(note.groups, fields.groupKey);
        toast(`Перенесено в группу «${movedGrp.name}»`);
      }
    } catch (err) {
      if (gen !== state.sessionGen) return;
      if (state.note !== note) {
        handleError(err, 'Не удалось изменить пункт');
        return;
      }
      state.busyItems.delete(id);
      const cur = note.items.find((i) => i.id === id);
      if (cur) Object.assign(cur, prev);
      syncStats();
      handleItemError(err, 'Не удалось изменить пункт');
    } finally {
      if (gen === state.sessionGen && state.note === note) {
        state.busyItems.delete(id);
        renderItems();
      }
    }
  });
}

function replaceItem(saved) {
  const n = state.note;
  if (!n || !saved || saved.noteId !== n.id) return;
  normItem(saved);
  const idx = n.items.findIndex((i) => i.id === saved.id);
  if (idx >= 0) n.items[idx] = saved;
  else n.items.push(saved);
  syncStats();
}

function onMoveToDoneClick(id) {
  const note = state.note;
  const item = findItem(id);
  if (!note || !canEdit() || !item || item.id < 0 || state.busyItems.has(id) || note.bulkBusy || item.status !== 'to_buy') return;
  if (item.quantity && item.quantity.trim()) {
    openTransferDialog(item);
  } else {
    moveItem(id, 'bought');
  }
}

function showTransferError(message) {
  dom.tqtyError.textContent = message;
  dom.tqtyError.hidden = false;
}

function hideTransferError() {
  dom.tqtyError.hidden = true;
  dom.tqtyError.textContent = '';
}

function updateTransferUI() {
  const ctx = state.transfer;
  if (!ctx) return;
  const raw = dom.tqtyInput.value.trim();
  const curQ = parseQty(raw);
  const origQ = ctx.origParsed;

  if (!curQ) {
    dom.tqtyDec.disabled = true;
    dom.tqtyInc.disabled = true;
  } else {
    dom.tqtyDec.disabled = decCompare(curQ.num, DEC_ONE) <= 0;
    const plusOne = decAdd(curQ.num, DEC_ONE);
    const effUnit = curQ.unit || (origQ ? origQ.unit : '');
    const sep = effUnit ? (curQ.unit ? curQ.sep : (origQ && origQ.unit ? origQ.sep : ' ')) : '';
    const comma = curQ.comma || (origQ ? origQ.comma : false);
    const nextStr = formatQty(plusOne, effUnit, { comma, sep });
    dom.tqtyInc.disabled = decCompare(plusOne, DEC_MAX) > 0 || nextStr.length > ITEM_QTY_MAX;
  }

  if (origQ && curQ) {
    const compat = curQ.unit === '' || normUnit(curQ.unit) === normUnit(origQ.unit);
    if (compat) {
      const effUnit = curQ.unit === '' ? origQ.unit : curQ.unit;
      const comma = curQ.comma || origQ.comma;
      const sep = effUnit ? (curQ.unit ? curQ.sep : (origQ.unit ? origQ.sep : ' ')) : '';
      const cmp = decCompare(curQ.num, origQ.num);
      if (cmp < 0) {
        const diff = decSub(origQ.num, curQ.num);
        dom.tqtyHint.textContent = `Останется в «Сделать»: ${formatQty(diff, effUnit, { comma, sep })}`;
        dom.tqtyHint.dataset.mode = 'split';
      } else if (cmp === 0) {
        dom.tqtyHint.textContent = 'Будет перенесено полностью';
        dom.tqtyHint.dataset.mode = 'full';
      } else {
        dom.tqtyHint.textContent = `Будет перенесено в «Готово»: ${formatQty(curQ.num, effUnit, { comma, sep })}`;
        dom.tqtyHint.dataset.mode = 'over';
      }
    } else {
      dom.tqtyHint.textContent = `Будет перенесено в «Готово»: ${raw}`;
      dom.tqtyHint.dataset.mode = 'full';
    }
  } else if (!raw) {
    dom.tqtyHint.textContent = origQ ? '' : 'Будет перенесено полностью';
    dom.tqtyHint.dataset.mode = '';
  } else if (isNonPositiveNumeric(raw)) {
    dom.tqtyHint.textContent = '';
    dom.tqtyHint.dataset.mode = '';
  } else {
    dom.tqtyHint.textContent = raw === ctx.origQty ? 'Будет перенесено полностью' : `Будет перенесено в «Готово»: ${raw}`;
    dom.tqtyHint.dataset.mode = 'full';
  }
}

function stepTransferQty(delta) {
  const ctx = state.transfer;
  if (!ctx) return;
  const curQ = parseQty(dom.tqtyInput.value.trim());
  if (!curQ) return;
  const nextNum = decAdd(curQ.num, { val: delta, scale: 0 });
  if (nextNum.val <= 0n || decCompare(nextNum, DEC_MAX) > 0) return;
  const origQ = ctx.origParsed;
  const effUnit = curQ.unit || (origQ ? origQ.unit : '');
  const sep = effUnit ? (curQ.unit ? curQ.sep : (origQ && origQ.unit ? origQ.sep : ' ')) : '';
  const comma = curQ.comma || (origQ ? origQ.comma : false);
  const nextStr = formatQty(nextNum, effUnit, { comma, sep });
  if (nextStr.length > ITEM_QTY_MAX) return;
  const active = document.activeElement;
  dom.tqtyInput.value = nextStr;
  hideTransferError();
  updateTransferUI();
  // Never steal focus into #tqty-input (avoids popping up mobile keyboard).
  if ((active === dom.tqtyDec && dom.tqtyDec.disabled) || (active === dom.tqtyInc && dom.tqtyInc.disabled)) {
    dom.tqtyOk.focus();
  }
}

function openTransferDialog(item) {
  const origQty = (item.quantity || '').trim();
  state.transfer = {
    noteId: state.note.id,
    itemId: item.id,
    origQty,
    origParsed: parseQty(origQty),
  };
  dom.tqtyItem.textContent = `«${item.text}»`;
  dom.tqtyOrig.textContent = `Сейчас в «Сделать»: ${origQty}`;
  dom.tqtyInput.value = origQty;
  hideTransferError();
  updateTransferUI();
  openModal(dom.transferDialog);
  // Keep initial focus on OK — never on #tqty-input (mobile keyboard stays hidden; Enter confirms).
  dom.tqtyOk.focus();
}

function cancelTransferDialog() {
  const ctx = state.transfer;
  state.transfer = null;
  closeModal(dom.transferDialog);
  if (ctx && state.note && state.note.id === ctx.noteId) {
    const btn = dom.shoppingView.querySelector(`[data-focus-key="move-${ctx.itemId}"]`);
    if (btn) btn.focus({ preventScroll: true });
  }
}

dom.tqtyDec.addEventListener('click', () => stepTransferQty(-1n));
dom.tqtyInc.addEventListener('click', () => stepTransferQty(1n));
dom.tqtyInput.addEventListener('input', () => {
  hideTransferError();
  updateTransferUI();
});
dom.tqtyCancel.addEventListener('click', cancelTransferDialog);
dom.transferDialog.addEventListener('cancel', (e) => {
  e.preventDefault();
  cancelTransferDialog();
});
dom.transferDialog.addEventListener('click', (e) => {
  if (e.target === dom.transferDialog) cancelTransferDialog();
});
dom.tqtyForm.addEventListener('submit', (e) => {
  e.preventDefault();
  const ctx = state.transfer;
  if (!ctx) return;
  const raw = dom.tqtyInput.value.trim();
  if (raw.length > ITEM_QTY_MAX) {
    showTransferError(`Не длиннее ${ITEM_QTY_MAX} символов`);
    return;
  }
  if ((ctx.origParsed && !raw) || isNonPositiveNumeric(raw)) {
    showTransferError('Укажите количество больше 0 (или нажмите «Отмена»)');
    return;
  }
  state.transfer = null;
  closeModal(dom.transferDialog);
  if (state.note && state.note.id === ctx.noteId) {
    const opts = !raw && !ctx.origParsed ? { fromDialog: true } : { quantity: raw, fromDialog: true };
    moveItem(ctx.itemId, 'bought', opts);
  }
});

async function moveItem(id, status, { quantity, fromDialog = false } = {}) {
  const note = state.note;
  const item = findItem(id);
  if (!note || !canEdit() || !item || item.id < 0 || state.busyItems.has(id) || note.bulkBusy || item.status === status) return;

  const hasQty = quantity !== undefined;
  const partial = hasQty && isPartialTransfer(item, status, quantity);

  // Keyboard / dialog flow: keep focus cleanly in the source column.
  let focusKey = null;
  const active = document.activeElement;
  const prefix = status === 'bought' ? 'move' : 'ret';
  if (partial) {
    focusKey = `${prefix}-${id}`;
  } else if (fromDialog || (active && active.dataset && active.dataset.focusKey === `${prefix}-${id}`)) {
    const list = visibleItemsByStatus(item.status);
    const idx = list.findIndex((i) => i.id === id);
    const neighbour = list[idx + 1] || list[idx - 1];
    if (neighbour) focusKey = `${prefix}-${neighbour.id}`;
    else focusKey = status === 'bought' ? 'add-text' : null;
  }

  const gen = state.sessionGen;
  const baseVer = Number.isInteger(item.version) && item.version > 0 ? item.version : null;
  const prev = { status: item.status, position: item.position, quantity: item.quantity };
  const basePayload = !hasQty || quantity === (item.quantity || '') ? { status } : { status, quantity };

  if (partial) {
    // Partial split keeps row `id` in «Сделать» with remaining quantity on the server.
    state.busyItems.add(id);
    renderItems(focusKey);
  } else {
    item.status = status;
    item.position = nextPosition(status);
    if (hasQty) item.quantity = quantity;
    triggerFlash(id);
    state.busyItems.add(id);
    syncStats();
    renderItems(focusKey);
  }

  await enqueueItemOp(note, async () => {
    if (gen !== state.sessionGen) return;
    try {
      const expectedVersion = resolveChainedVersion(note, id, baseVer);
      const payload = expectedVersion !== null ? { ...basePayload, expectedVersion } : basePayload;
      const res = await api.patchItem(note.id, id, payload);
      if (gen !== state.sessionGen) return;
      recordPatchItemVersionBumps(note, id, expectedVersion, res);
      if (state.note !== note) return;
      state.busyItems.delete(id);
      applyPatchItemResponse(note, id, res);
    } catch (err) {
      if (gen !== state.sessionGen) return;
      if (state.note !== note) {
        handleError(err, 'Не удалось перенести пункт');
        return;
      }
      state.busyItems.delete(id);
      const cur = note.items.find((i) => i.id === id);
      if (cur) Object.assign(cur, prev);
      syncStats();
      handleItemError(err, 'Не удалось перенести пункт');
    } finally {
      if (gen === state.sessionGen && state.note === note) {
        state.busyItems.delete(id);
        renderItems();
      }
    }
  });
}

async function deleteItem(id) {
  const note = state.note;
  const item = findItem(id);
  if (!note || !canEdit() || !item || item.id < 0 || state.busyItems.has(id) || note.bulkBusy) return;

  let focusKey = null;
  const active = document.activeElement;
  if (active && active.dataset && active.dataset.focusKey === `del-${id}`) {
    const list = visibleItemsByStatus(item.status);
    const idx = list.findIndex((i) => i.id === id);
    const neighbour = list[idx + 1] || list[idx - 1];
    focusKey = neighbour ? `del-${neighbour.id}` : (item.status === 'to_buy' ? 'add-text' : null);
  }

  const gen = state.sessionGen;
  const baseVer = Number.isInteger(item.version) && item.version > 0 ? item.version : null;
  const index = note.items.indexOf(item);
  note.items.splice(index, 1);
  if (state.editingItemId === id) state.editingItemId = null;
  state.busyItems.add(id);
  syncStats();
  renderItems(focusKey);
  await enqueueItemOp(note, async () => {
    if (gen !== state.sessionGen) return;
    try {
      const expectedVersion = resolveChainedVersion(note, id, baseVer) ?? undefined;
      await api.deleteItem(note.id, id, expectedVersion);
      if (gen !== state.sessionGen || state.note !== note) return;
      touchNote(new Date().toISOString());
    } catch (err) {
      if (gen !== state.sessionGen) return;
      if (state.note !== note) {
        handleError(err, 'Не удалось удалить пункт');
        return;
      }
      if (isNotFound(err)) {
        refreshActiveNote(); // item (or access) already gone — resync
        return;
      }
      if (!note.items.some((i) => i.id === id)) note.items.splice(Math.min(index, note.items.length), 0, item);
      syncStats();
      handleItemError(err, 'Не удалось удалить пункт');
    } finally {
      if (gen === state.sessionGen && state.note === note) {
        state.busyItems.delete(id);
        renderItems();
      }
    }
  });
}

function showAddError(message, field = 'text') {
  dom.addError.textContent = message;
  dom.addError.hidden = false;
  if (field === 'text') dom.addText.setAttribute('aria-invalid', 'true');
  else dom.addText.removeAttribute('aria-invalid');
  if (field === 'qty') dom.addQty.setAttribute('aria-invalid', 'true');
  else dom.addQty.removeAttribute('aria-invalid');
}

function hideAddError() {
  dom.addError.hidden = true;
  dom.addError.textContent = '';
  dom.addText.removeAttribute('aria-invalid');
  dom.addQty.removeAttribute('aria-invalid');
}

dom.addText.addEventListener('input', () => {
  if (!dom.addError.hidden) hideAddError();
});
dom.addQty.addEventListener('input', () => {
  if (!dom.addError.hidden) hideAddError();
});

dom.addForm.addEventListener('submit', async (e) => {
  e.preventDefault();
  const note = state.note;
  if (!note || note.type !== 'todo' || !canEdit()) return;
  const text = dom.addText.value.trim();
  const quantity = dom.addQty.value.trim();
  if (!text) {
    showAddError('Введите название пункта', 'text');
    dom.addText.focus();
    return;
  }
  if (text.length > ITEM_TEXT_MAX) {
    showAddError(`Не длиннее ${ITEM_TEXT_MAX} символов`, 'text');
    dom.addText.focus();
    return;
  }
  if (quantity.length > ITEM_QTY_MAX) {
    showAddError(`Количество — не длиннее ${ITEM_QTY_MAX} символов`, 'qty');
    dom.addQty.focus();
    return;
  }
  if (quantity && classifyNonPositiveQty(quantity) !== null) {
    showAddError('Количество должно быть больше 0', 'qty');
    dom.addQty.focus();
    dom.addQty.select();
    return;
  }

  // Clear inputs immediately for rapid entry. Skip optimistic duplicate row if a
  // same-name item already exists in «Сделать» (likely to merge quantities server-side).
  closeGroupMenus({ restoreFocus: false });
  hideAddError();
  const groupKey = state.addGroupKey || 'other';
  dom.addText.value = '';
  dom.addQty.value = '';
  dom.addText.focus();
  const keyLower = text.toLowerCase();
  const likelyDuplicate = note.items.some((i) => i.status === 'to_buy' && i.text.toLowerCase() === keyLower);
  let tempId = null;
  if (!likelyDuplicate) {
    state.tempSeq += 1;
    tempId = -state.tempSeq;
    const nowIso = new Date().toISOString();
    note.items.push({
      id: tempId,
      noteId: note.id,
      text,
      quantity,
      groupKey,
      status: 'to_buy',
      position: nextPosition('to_buy'),
      createdAt: nowIso,
      updatedAt: nowIso,
    });
    syncStats();
    renderItems();
    dom.listToBuy.lastElementChild?.scrollIntoView({ block: 'nearest' });
  }

  const gen = state.sessionGen;
  await enqueueItemOp(note, async () => {
    let scrollRowId = null;
    try {
      const body = { text, groupKey };
      if (quantity) body.quantity = quantity;
      const res = await api.addItem(note.id, body);
      if (gen !== state.sessionGen || state.note !== note) return;
      if (res.merged === true && res.item && Number.isInteger(res.item.version)) {
        const prevTarget = note.items.find((i) => i.id === res.item.id);
        const prevVer = prevTarget ? resolveChainedVersion(note, res.item.id, prevTarget.version) : null;
        if (prevVer !== null && res.item.version > prevVer) {
          recordOwnVersionBump(note, res.item.id, prevVer, res.item.version);
        }
      }
      if (tempId !== null) {
        const idx = note.items.findIndex((i) => i.id === tempId);
        if (idx >= 0) note.items.splice(idx, 1);
      }
      if (Array.isArray(res.items)) {
        applyServerItems(note, res.items);
      } else if (res.item) {
        replaceItem(res.item);
      }
      if (Array.isArray(res.groups) || Array.isArray(res.recentGroupKeys)) {
        syncNoteGroups(note, res);
        renderGroupPicker();
      }
      if (res.item && res.item.updatedAt) touchNote(res.item.updatedAt);
      if (res.merged === true && res.item) {
        triggerFlash(res.item.id);
        scrollRowId = res.item.id;
        toast(`Количество обновлено: «${res.item.text}» — ${res.item.quantity}`);
      } else if (res.item && state.groupFilter !== 'all' && (res.item.groupKey || 'other') !== state.groupFilter) {
        const addedGrp = resolveGroup(note.groups, res.item.groupKey);
        toast(`Добавлено в группу «${addedGrp.name}»`);
      } else if (tempId === null && res.item) {
        scrollRowId = res.item.id;
      }
    } catch (err) {
      if (gen !== state.sessionGen || state.note !== note) return;
      if (tempId !== null) {
        note.items = note.items.filter((i) => i.id !== tempId);
        syncStats();
      }
      if (handleSessionError(err)) return;
      if (isForbidden(err) || isNotFound(err)) {
        handleItemError(err, 'Не удалось добавить пункт');
        return;
      }
      if (!dom.addText.value && !dom.addQty.value) {
        dom.addText.value = text;
        dom.addQty.value = quantity;
      }
      const errField = err instanceof ApiError && err.code === 'VALIDATION_ERROR' && quantity ? 'qty' : 'text';
      showAddError(err.message || 'Не удалось добавить пункт', errField);
    } finally {
      if (gen === state.sessionGen && state.note === note) {
        renderItems();
        if (scrollRowId !== null) {
          dom.listToBuy.querySelector(`[data-id="${Number(scrollRowId)}"]`)?.scrollIntoView({ block: 'nearest' });
        }
      }
    }
  });
});

async function bulk(action) {
  const note = state.note;
  if (!note || !canEdit() || note.bulkBusy) return;
  const gen = state.sessionGen;
  const src = action === 'move_all_to_bought' ? 'to_buy' : 'bought';
  if (action === 'clear_bought') {
    if (note.clearConfirming) return;
    note.clearConfirming = true;
    try {
      while (note.itemChain && (note.pendingOpCount || 0) > 0) {
        await note.itemChain;
        if (gen !== state.sessionGen || state.note !== note || !canEdit() || note.bulkBusy) return;
      }
      const count = itemsByStatus(src).filter((i) => i.id > 0).length;
      if (count === 0) return;
      const ok = await confirmDialog({
        title: 'Очистить готовое?',
        message: `${count} ${plural(count, 'пункт будет удалён', 'пункта будут удалены', 'пунктов будут удалены')} из списка.`,
        confirmText: 'Очистить',
      });
      if (!ok || gen !== state.sessionGen || state.note !== note || !canEdit() || note.bulkBusy) return;
    } finally {
      note.clearConfirming = false;
    }
  }
  const expectedItems = itemsByStatus(src)
    .filter((i) => i.id > 0 && Number.isInteger(i.version) && i.version > 0)
    .map((i) => [i.id, i.version]);
  note.bulkBusy = true;
  renderItems();
  await enqueueItemOp(note, async () => {
    if (gen !== state.sessionGen) {
      note.bulkBusy = false;
      return;
    }
    try {
      const resolvedExpected = expectedItems.map(([id, baseVer]) => [id, resolveChainedVersion(note, id, baseVer) ?? baseVer]);
      const { items } = await api.bulkItems(note.id, action, resolvedExpected);
      if (gen !== state.sessionGen || state.note !== note) return;
      applyServerItems(note, items);
      touchNote(new Date().toISOString());
    } catch (err) {
      if (gen !== state.sessionGen) return;
      if (state.note !== note) {
        handleError(err, 'Не удалось выполнить действие');
        return;
      }
      handleItemError(err, 'Не удалось выполнить действие');
    } finally {
      note.bulkBusy = false;
      if (gen === state.sessionGen && state.note === note) renderItems();
    }
  });
}

dom.allBought.addEventListener('click', () => bulk('move_all_to_bought'));
dom.restoreAll.addEventListener('click', () => bulk('restore_all_to_buy'));
dom.clearBought.addEventListener('click', () => bulk('clear_bought'));

/* ------------------------------------------------------------------ *
 * Sharing dialog («Доступ к заметке»)
 * ------------------------------------------------------------------ */

function showShareError(message) {
  dom.shareError.textContent = message;
  dom.shareError.hidden = false;
}

function hideShareError() {
  dom.shareError.hidden = true;
  dom.shareError.textContent = '';
}

function setShareBusy(busy) {
  state.share.busy = busy;
  dom.shareDialog.setAttribute('aria-busy', String(busy));
  for (const node of dom.shareDialog.querySelectorAll('button, select, input')) {
    if (node === dom.shareClose || node === dom.shareX) continue;
    node.disabled = busy;
  }
  if (!busy) renderShareForm();
}

/** Updates the share data of the note everywhere it is shown. */
function applyShares(note, shares) {
  note.shares = Array.isArray(shares) ? shares : [];
  note.shareCount = note.shares.length;
  const s = findSummary(note.id);
  if (s) s.shareCount = note.shareCount;
  if (state.note === note) renderRole();
  scheduleListRender();
}

function renderShareForm() {
  const note = state.share.note;
  if (!note) return;
  const shared = new Set(note.shares.map((s) => s.username.toLowerCase()));
  const available = state.share.contacts.filter((c) => !shared.has(c.username.toLowerCase()));
  const previous = dom.shareUser.value;

  const options = [el('option', { value: '', text: available.length ? 'Выберите пользователя…' : 'Нет доступных пользователей' })];
  for (const c of available) options.push(el('option', { value: c.username, text: c.username }));
  dom.shareUser.replaceChildren(...options);
  if (previous && available.some((c) => c.username === previous)) dom.shareUser.value = previous;

  const busy = state.share.busy;
  dom.shareUser.disabled = busy || available.length === 0;
  dom.shareSubmit.disabled = busy || !dom.shareUser.value;
  if (state.share.contacts.length === 0) {
    dom.shareUserHint.textContent = 'Ваш список пользователей пуст — добавьте логин в разделе ниже.';
  } else if (available.length === 0) {
    dom.shareUserHint.textContent = 'Доступ уже открыт всем пользователям из вашего списка.';
  } else {
    dom.shareUserHint.textContent = '';
  }

  // Saved contacts as removable chips.
  dom.contactChips.replaceChildren(...state.share.contacts.map((c) => el('li', { className: 'chip' },
    el('span', { className: 'chip-text', text: c.username }),
    el('button', {
      type: 'button',
      className: 'chip-x',
      title: 'Убрать из списка',
      'aria-label': `Убрать ${c.username} из списка`,
      disabled: busy,
      onclick: () => removeContact(c.username),
      text: '×',
    }))));

  // Current shares with inline permission change.
  dom.shareNone.hidden = note.shares.length > 0;
  dom.shareList.replaceChildren(...note.shares.map((s) => {
    const select = el('select', {
      className: 'input sm',
      'aria-label': `Права для ${s.username}`,
      disabled: busy,
    },
    el('option', { value: 'read', text: PERM_LABELS.read }),
    el('option', { value: 'write', text: PERM_LABELS.write }));
    select.value = s.permission === 'write' ? 'write' : 'read';
    select.addEventListener('change', () => changeSharePermission(s.username, select.value));
    return el('li', { className: 'share-row' },
      el('span', { className: 'avatar sm', 'aria-hidden': 'true', text: s.username.charAt(0).toUpperCase() }),
      el('span', { className: 'share-name', text: s.username }),
      select,
      el('button', {
        type: 'button',
        className: 'btn ghost sm danger-text',
        disabled: busy,
        'aria-label': `Убрать доступ для ${s.username}`,
        onclick: () => removeShare(s.username),
        text: 'Убрать',
      }));
  }));
}

/** Runs a pure share-dialog API call (fn) and applies state updates only if still current. */
async function shareRequest(fn, apply) {
  const note = state.share.note;
  if (!note || state.share.busy) return null;
  const seq = state.share.seq;
  const gen = state.sessionGen;
  hideShareError();
  setShareBusy(true);
  try {
    const result = await fn(note);
    if (seq !== state.share.seq || gen !== state.sessionGen) return null;
    return apply ? apply(result, note) : result;
  } catch (err) {
    if (seq !== state.share.seq || gen !== state.sessionGen) return null;
    if (handleSessionError(err)) return null;
    if (isNotFound(err) || isForbidden(err)) {
      closeModal(dom.shareDialog);
      state.share.note = null;
      handleItemError(err, 'Нет доступа');
      return null;
    }
    showShareError(err.message || 'Не удалось выполнить действие');
    return null;
  } finally {
    if (seq === state.share.seq && gen === state.sessionGen) setShareBusy(false);
  }
}

async function openShareDialog() {
  const note = state.note;
  if (!note || !note.isOwner) return;
  state.share.seq += 1;
  state.share.note = note;
  state.share.contacts = [];
  hideShareError();
  dom.shareNoteTitle.textContent = note.title.trim() || 'Без названия';
  dom.contactInput.value = '';
  dom.sharePerm.value = 'read';
  renderShareForm();
  openModal(dom.shareDialog);
  await shareRequest(
    (n) => Promise.all([api.listContacts(), api.listShares(n.id)]),
    ([{ contacts }, { shares }], n) => {
      state.share.contacts = Array.isArray(contacts) ? contacts : [];
      applyShares(n, shares);
    },
  );
  if (state.share.note === note) dom.shareUser.focus();
}

function closeShareDialog() {
  closeModal(dom.shareDialog);
}

dom.shareBtn.addEventListener('click', openShareDialog);
dom.shareClose.addEventListener('click', closeShareDialog);
dom.shareX.addEventListener('click', closeShareDialog);
dom.shareDialog.addEventListener('close', () => {
  state.share.note = null;
  state.share.seq += 1;
  state.share.busy = false;
  dom.shareDialog.setAttribute('aria-busy', 'false');
  if (state.note && !dom.shareBtn.hidden) dom.shareBtn.focus({ preventScroll: true });
});
dom.shareUser.addEventListener('change', () => {
  dom.shareSubmit.disabled = state.share.busy || !dom.shareUser.value;
});

dom.shareForm.addEventListener('submit', async (e) => {
  e.preventDefault();
  const username = dom.shareUser.value;
  const permission = dom.sharePerm.value === 'write' ? 'write' : 'read';
  if (!username) {
    showShareError('Выберите пользователя из списка');
    return;
  }
  const done = await shareRequest(
    (n) => api.share(n.id, username, permission),
    ({ shares }, n) => {
      applyShares(n, shares);
      return true;
    },
  );
  if (done) {
    dom.shareUser.value = '';
    renderShareForm();
    toast(`Доступ для ${username} открыт`);
  }
});

async function changeSharePermission(username, permission) {
  const perm = permission === 'write' ? 'write' : 'read';
  await shareRequest(
    (n) => api.share(n.id, username, perm),
    ({ shares }, n) => { applyShares(n, shares); },
  );
  renderShareForm();
}

async function removeShare(username) {
  const done = await shareRequest(
    (n) => api.unshare(n.id, username),
    ({ shares }, n) => {
      applyShares(n, shares);
      return true;
    },
  );
  if (done) toast(`Доступ для ${username} закрыт`);
}

dom.contactForm.addEventListener('submit', async (e) => {
  e.preventDefault();
  const username = dom.contactInput.value.trim();
  if (!USERNAME_RE.test(username)) {
    showShareError('Логин: 3–32 символа, начинается с латинской буквы или цифры, далее _ . -');
    dom.contactInput.focus();
    return;
  }
  if (state.user && sameUser(username, state.user.username)) {
    showShareError('Нельзя добавить самого себя');
    dom.contactInput.focus();
    return;
  }
  const added = await shareRequest(
    () => api.addContact(username),
    ({ contact, contacts }) => {
      state.share.contacts = Array.isArray(contacts) ? contacts : state.share.contacts;
      return contact && typeof contact.username === 'string' ? contact.username : username;
    },
  );
  if (added) {
    dom.contactInput.value = '';
    renderShareForm();
    const option = Array.from(dom.shareUser.options).find((o) => sameUser(o.value, added));
    if (option) {
      dom.shareUser.value = option.value;
      dom.shareSubmit.disabled = false;
      dom.shareUser.focus();
    } else {
      dom.contactInput.focus();
    }
  }
});

async function removeContact(username) {
  await shareRequest(
    () => api.deleteContact(username),
    ({ contacts }) => {
      state.share.contacts = Array.isArray(contacts)
        ? contacts
        : state.share.contacts.filter((c) => !sameUser(c.username, username));
    },
  );
}

/* ------------------------------------------------------------------ *
 * Page lifecycle: never lose keystrokes
 * ------------------------------------------------------------------ */

document.addEventListener('visibilitychange', () => {
  if (document.visibilityState === 'hidden') {
    stopNotePolling();
    if (hasPending()) flushSave();
  } else if (state.user && !dom.app.hidden) {
    loadNotes({ preserveCount: true }); // pick up notes shared/changed while away without shrinking pagination
    startNotePolling();
    pollActiveNote();
  }
});

window.addEventListener('pagehide', () => {
  if (state.note && hasAnyDraft(state.note.id)) saveLocalDraft(state.note.id);
  const noteId = state.pendingNoteId ?? state.saveInFlightNoteId;
  if (noteId === null) return;
  if (isNoteConflicted(noteId)) return;
  const inFlight = state.saveInFlightNoteId === noteId;
  if (inFlight && state.saveInFlightKeepalive && !hasPending()) return;
  const fields = getCombinedDraftFields(noteId);
  if (Object.keys(fields).length === 0) return;
  clearTimeout(state.saveTimer);
  state.saveTimer = null;
  // Best-effort final write that survives page unload. Pending is kept so a
  // regular flush still runs if the page is restored from the bfcache.
  const n = state.note;
  if (n && n.id === noteId && !n.isOwner && 'pinned' in fields && Object.keys(fields).length > 1) {
    delete fields.pinned;
  }
  const baseVer = state.draftBaseVersion ?? (n && n.id === noteId && Number.isInteger(n.version) ? n.version : null);
  if (hasEditableNoteFields(fields) && baseVer !== null) {
    fields.expectedVersion = baseVer;
  }
  state.keepalivePending = { noteId, version: baseVer };
  api.patchNote(noteId, fields, { keepalive: true }).catch(() => {});
});

window.addEventListener('pageshow', async (e) => {
  if (!e.persisted) return;
  const ka = state.keepalivePending;
  state.keepalivePending = null;
  const note = state.note;
  if (!ka || !state.user || !note || note.id !== ka.noteId) return;
  const gen = state.sessionGen;
  if (state.saveInFlightNoteId === note.id) {
    await state.saveChain;
    if (gen !== state.sessionGen || state.note !== note) return;
  }
  const startMutSeq = note.mutationSeq || 0;
  try {
    const { note: fresh } = await api.getNote(note.id);
    if (gen !== state.sessionGen || state.note !== note) return;
    if ((note.mutationSeq || 0) !== startMutSeq) {
      if (hasPending() && !state.saveTimer && state.saveInFlightNoteId !== note.id && !isNoteConflicted(note.id)) {
        flushSave();
      }
      return;
    }
    normalizeNote(fresh);
    if (state.pendingNoteId === note.id) {
      for (const [k, v] of Object.entries(state.pending)) {
        if (k in fresh && noteFieldMatchesServer(k, v, fresh[k])) delete state.pending[k];
      }
    }
    if (!hasPending()) {
      clearTimeout(state.retryTimer);
      state.retryTimer = null;
      clearNoteConflict();
      fastForwardCleanEditor(note, fresh);
      state.draftBaseVersion = null;
      clearLocalDraft(note.id);
      applyServerNote(fresh);
      if (!state.saveTimer && !isNoteConflicted(note.id)) setSaveState('saved');
    } else if (
      hasEditableNoteFields(state.pending)
      && ka.version !== null
      && Number.isInteger(fresh.version)
      && fresh.version !== ka.version
    ) {
      showNoteConflict(note.id);
      state.noteConflict.serverNote = fresh;
      if (fresh.updatedAt) {
        dom.conflictText.textContent = `Заметка изменена на другом устройстве (${formatWhen(fresh.updatedAt)}). Выберите действие:`;
      }
      setSaveState('error', 'Заметка изменена на другом устройстве');
    } else {
      fastForwardCleanEditor(note, fresh, { skipFields: state.pending });
      flushSave();
    }
  } catch (err) {
    if (gen !== state.sessionGen) return;
    if (handleSessionError(err)) return;
    if (isNotFound(err)) {
      removeNoteLocally(note.id);
      toast('Заметка удалена или доступ к ней закрыт', 'error');
      return;
    }
    if (state.note === note && state.pendingNoteId === note.id && hasPending() && !isNoteConflicted(note.id)) {
      setSaveState('error', (err && err.message) || 'Не удалось проверить сохранение');
      if (isTransient(err)) {
        clearTimeout(state.retryTimer);
        state.retryTimer = setTimeout(() => {
          if (gen === state.sessionGen && state.note === note && state.saveState === 'error' && hasPending()) {
            flushSave();
          }
        }, RETRY_DELAY);
      }
    }
  }
});

window.addEventListener('beforeunload', (e) => {
  if (state.saveState === 'error' && hasPending()) {
    e.preventDefault();
    e.returnValue = '';
  }
});

// Refresh relative timestamps once a minute.
setInterval(() => {
  if (state.user && !document.hidden && !dom.app.hidden) {
    renderList();
    renderMeta();
  }
}, 60000);

/* ------------------------------------------------------------------ *
 * Init
 * ------------------------------------------------------------------ */

buildPalette();
renderThemeToggle();
pruneExpiredLocalDrafts();
boot();
