// Thin REST client for the Notes & ToDo API.
// All mutating requests carry Content-Type: application/json and the
// X-Requested-With: notes-webapp CSRF header, with same-origin credentials.
//
// The API base is resolved relative to this module, so the app works both at
// the site root (/api/...) and behind a reverse-proxy subpath (/notes/api/...),
// regardless of the SPA route currently shown in the address bar.
export const API_BASE = new URL('../api', import.meta.url).pathname.replace(/\/+$/, '');

export class ApiError extends Error {
  constructor(status, code, message) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.code = code;
  }
}

const MUTATING = new Set(['POST', 'PATCH', 'PUT', 'DELETE']);
// Browsers cap keepalive request bodies at 64 KiB in total (UTF-8 bytes).
const KEEPALIVE_LIMIT = 60000;
const DEFAULT_TIMEOUT_MS = 20000;
const UTF8_ENCODER = new TextEncoder();

function defaultMessage(status) {
  if (status === 401) return 'Требуется вход в аккаунт';
  if (status === 403) return 'Доступ запрещён';
  if (status === 404) return 'Не найдено';
  if (status === 409) return 'Конфликт данных';
  if (status === 413) return 'Слишком большой объём данных';
  if (status === 429) return 'Слишком много запросов, попробуйте позже';
  if (status >= 500) return 'Ошибка сервера, попробуйте позже';
  return `Ошибка запроса (${status})`;
}

async function request(method, path, body, options = {}) {
  const headers = { Accept: 'application/json' };
  const init = { method, credentials: 'same-origin', headers, cache: 'no-store' };
  if (MUTATING.has(method)) {
    headers['Content-Type'] = 'application/json';
    headers['X-Requested-With'] = 'notes-webapp';
    init.body = JSON.stringify(body ?? {});
    if (options.keepalive && UTF8_ENCODER.encode(init.body).length < KEEPALIVE_LIMIT) init.keepalive = true;
  }

  let timeoutId = null;
  let timedOut = false;
  const extSignal = options.signal || null;
  let onExtAbort = null;
  if (!init.keepalive) {
    const timeoutMs = Number.isFinite(options.timeoutMs) && options.timeoutMs > 0
      ? options.timeoutMs
      : DEFAULT_TIMEOUT_MS;
    const ac = new AbortController();
    if (extSignal && extSignal.aborted) {
      ac.abort();
    } else {
      if (extSignal) {
        onExtAbort = () => ac.abort();
        extSignal.addEventListener('abort', onExtAbort, { once: true });
      }
      timeoutId = setTimeout(() => {
        if (ac.signal.aborted) return;
        timedOut = true;
        ac.abort();
      }, timeoutMs);
    }
    init.signal = ac.signal;
  } else if (extSignal) {
    init.signal = extSignal;
  }

  let res;
  let data = null;
  let text = '';
  try {
    try {
      res = await fetch(`${API_BASE}${path}`, init);
    } catch (err) {
      if (timedOut) {
        throw new ApiError(0, 'NETWORK_TIMEOUT', 'Превышено время ожидания ответа сервера. Проверьте подключение.');
      }
      if (err && err.name === 'AbortError') throw err;
      throw new ApiError(0, 'NETWORK_ERROR', 'Нет связи с сервером. Проверьте подключение.');
    }

    try {
      text = await res.text();
    } catch (err) {
      if (timedOut) {
        throw new ApiError(0, 'NETWORK_TIMEOUT', 'Превышено время ожидания ответа сервера. Проверьте подключение.');
      }
      if (err && err.name === 'AbortError') throw err;
      text = '';
    }
  } finally {
    if (timeoutId !== null) clearTimeout(timeoutId);
    if (extSignal && onExtAbort) extSignal.removeEventListener('abort', onExtAbort);
  }
  if (text) {
    try {
      data = JSON.parse(text);
    } catch {
      data = null;
    }
  }

  if (!res.ok) {
    const message = data && typeof data.error === 'string' && data.error ? data.error : defaultMessage(res.status);
    const code = data && typeof data.code === 'string' && data.code ? data.code : `HTTP_${res.status}`;
    throw new ApiError(res.status, code, message);
  }
  if (data === null || typeof data !== 'object') {
    throw new ApiError(res.status, 'BAD_RESPONSE', 'Некорректный ответ сервера');
  }
  return data;
}

function id(value) {
  const n = Number(value);
  if (!Number.isSafeInteger(n) || n <= 0) {
    throw new ApiError(0, 'BAD_ID', 'Некорректный идентификатор');
  }
  return n;
}

const USERNAME_RE = /^[A-Za-z0-9][A-Za-z0-9_.-]{2,31}$/;
function uname(value) {
  const s = String(value ?? '');
  if (!USERNAME_RE.test(s)) throw new ApiError(0, 'BAD_USERNAME', 'Некорректное имя пользователя');
  return encodeURIComponent(s);
}

const NOTE_TYPES = new Set(['all', 'text', 'todo', 'shopping']);
const SCOPES = new Set(['all', 'mine', 'shared']);

export const api = {
  me: () => request('GET', '/auth/me'),
  login: (username, password) => request('POST', '/auth/login', { username, password }),
  logout: () => request('POST', '/auth/logout', {}),
  changePassword: (currentPassword, newPassword) =>
    request('POST', '/auth/change-password', { currentPassword, newPassword }),

  listNotes({ type = 'all', scope = 'all', q = '', limit, offset, cursor } = {}, options) {
    const params = new URLSearchParams({
      type: NOTE_TYPES.has(type) ? type : 'all',
      scope: SCOPES.has(scope) ? scope : 'all',
    });
    if (q) params.set('q', q);
    if (Number.isInteger(limit) && limit > 0) params.set('limit', String(limit));
    if (typeof cursor === 'string' && cursor) {
      params.set('cursor', cursor);
    } else if (Number.isInteger(offset) && offset > 0) {
      params.set('offset', String(offset));
    }
    return request('GET', `/notes?${params.toString()}`, undefined, options);
  },
  createNote: (data) => request('POST', '/notes', data),
  getNote: (noteId, options) => request('GET', `/notes/${id(noteId)}`, undefined, options),
  patchNote: (noteId, fields, options) => request('PATCH', `/notes/${id(noteId)}`, fields, options),
  deleteNote: (noteId) => request('DELETE', `/notes/${id(noteId)}`, {}),

  addItem: (noteId, data) => request('POST', `/notes/${id(noteId)}/items`, data),
  patchItem: (noteId, itemId, fields) => request('PATCH', `/notes/${id(noteId)}/items/${id(itemId)}`, fields),
  deleteItem(noteId, itemId, expectedVersion) {
    const q = Number.isInteger(expectedVersion) && expectedVersion > 0
      ? `?expectedVersion=${expectedVersion}`
      : '';
    return request('DELETE', `/notes/${id(noteId)}/items/${id(itemId)}${q}`, {});
  },
  bulkItems(noteId, action, expectedItems) {
    const body = { action };
    if (Array.isArray(expectedItems)) body.expectedItems = expectedItems;
    return request('POST', `/notes/${id(noteId)}/items/bulk`, body);
  },
  reorderItems(noteId, status, itemIds, expectedOrder) {
    const body = { status, itemIds };
    if (Array.isArray(expectedOrder)) body.expectedOrder = expectedOrder;
    return request('POST', `/notes/${id(noteId)}/items/reorder`, body);
  },

  listShares: (noteId) => request('GET', `/notes/${id(noteId)}/shares`),
  share: (noteId, username, permission) =>
    request('POST', `/notes/${id(noteId)}/shares`, { username, permission }),
  unshare: (noteId, username) => request('DELETE', `/notes/${id(noteId)}/shares/${uname(username)}`, {}),

  listContacts: () => request('GET', '/contacts'),
  addContact: (username) => request('POST', '/contacts', { username }),
  deleteContact: (username) => request('DELETE', `/contacts/${uname(username)}`, {}),

  listGroups(noteId) {
    const query = noteId !== undefined && noteId !== null ? `?noteId=${id(noteId)}` : '';
    return request('GET', `/groups${query}`);
  },
  createGroup(name, noteId) {
    const body = { name };
    if (noteId !== undefined && noteId !== null) body.noteId = id(noteId);
    return request('POST', '/groups', body);
  },
  deleteGroup: (groupId) => request('DELETE', `/groups/${id(groupId)}`, {}),
};
