// Built-in shopping/ToDo groups, 3D illustrated WebP sprite sheet, and dynamic canvas color
// tinting for user-defined custom groups.
// Strictly CSP- & XSS-safe: single relative ./img/groups/sprite.webp URL (CSS background-position
// for the 16 built-in tiles, canvas slice of tile 16 -> data:image/png cache for custom groups).

const HEX_COLOR_RE = /^#[0-9a-fA-F]{6}$/;
const SPRITE_VERSION = '21';
const SPRITE_COLS = 17;
const CUSTOM_TILE_INDEX = 16;
const SPRITE_SRC = `./img/groups/sprite.webp?v=${SPRITE_VERSION}`;

export const BUILTIN_GROUPS = Object.freeze([
  { key: 'vegetables', name: 'Овощи и зелень', color: '#16a34a', builtin: true, isOwner: false },
  { key: 'fruits', name: 'Фрукты и ягоды', color: '#e11d48', builtin: true, isOwner: false },
  { key: 'dairy', name: 'Молочка и яйца', color: '#0284c7', builtin: true, isOwner: false },
  { key: 'bakery', name: 'Хлеб и выпечка', color: '#d97706', builtin: true, isOwner: false },
  { key: 'meat', name: 'Мясо и птица', color: '#dc2626', builtin: true, isOwner: false },
  { key: 'deli', name: 'Гастрономия', color: '#c2410c', builtin: true, isOwner: false },
  { key: 'fish', name: 'Рыба и морепродукты', color: '#0891b2', builtin: true, isOwner: false },
  { key: 'grocery', name: 'Бакалея', color: '#ca8a04', builtin: true, isOwner: false },
  { key: 'drinks', name: 'Напитки', color: '#4f46e5', builtin: true, isOwner: false },
  { key: 'sweets', name: 'Сладости и снеки', color: '#db2777', builtin: true, isOwner: false },
  { key: 'frozen', name: 'Заморозка', color: '#06b6d4', builtin: true, isOwner: false },
  { key: 'household', name: 'Бытовая химия и дом', color: '#7c3aed', builtin: true, isOwner: false },
  { key: 'hygiene', name: 'Гигиена и аптека', color: '#0d9488', builtin: true, isOwner: false },
  { key: 'pets', name: 'Зоотовары', color: '#b45309', builtin: true, isOwner: false },
  { key: 'hardware', name: 'Хозтовары и ремонт', color: '#475569', builtin: true, isOwner: false },
  { key: 'other', name: 'Прочее', color: '#64748b', builtin: true, isOwner: false },
]);

const BUILTIN_MAP = new Map(BUILTIN_GROUPS.map((g) => [g.key, g]));
const BUILTIN_INDEX = new Map(BUILTIN_GROUPS.map((g, idx) => [g.key, idx]));
const FALLBACK_OTHER = BUILTIN_MAP.get('other');
const FALLBACK_OTHER_INDEX = BUILTIN_INDEX.get('other');
export const DEFAULT_RECENT_PAD = Object.freeze([
  'vegetables', 'fruits', 'dairy', 'bakery', 'meat', 'grocery', 'other',
]);

export function safeHexColor(color) {
  return typeof color === 'string' && HEX_COLOR_RE.test(color) ? color : FALLBACK_OTHER.color;
}

export function customGroupId(key) {
  if (typeof key !== 'string' || !key.startsWith('custom:')) return null;
  const n = Number(key.slice(7));
  return Number.isSafeInteger(n) && n > 0 ? n : null;
}

export function normalizeGroups(list) {
  if (!Array.isArray(list) || list.length === 0) {
    return BUILTIN_GROUPS.map((g) => ({ ...g }));
  }
  const out = [];
  const seen = new Set();
  for (const raw of list) {
    if (!raw || typeof raw !== 'object' || typeof raw.key !== 'string' || !raw.key || seen.has(raw.key)) continue;
    seen.add(raw.key);
    const fb = BUILTIN_MAP.get(raw.key);
    out.push({
      key: raw.key,
      name: typeof raw.name === 'string' && raw.name.trim() ? raw.name.trim() : (fb ? fb.name : raw.key),
      color: safeHexColor(raw.color || (fb ? fb.color : '')),
      builtin: Boolean(raw.builtin ?? fb),
      isOwner: Boolean(raw.isOwner),
    });
  }
  if (!seen.has('other')) out.push({ ...FALLBACK_OTHER });
  return out;
}

export function resolveGroup(groups, key) {
  const k = typeof key === 'string' && key ? key : 'other';
  if (Array.isArray(groups)) {
    const found = groups.find((g) => g.key === k);
    if (found) return found;
  }
  return BUILTIN_MAP.get(k) || FALLBACK_OTHER;
}

export function resolveRecentKeys(groups, recentKeys) {
  const valid = new Set((Array.isArray(groups) && groups.length ? groups : BUILTIN_GROUPS).map((g) => g.key));
  const out = [];
  const seen = new Set();
  if (Array.isArray(recentKeys)) {
    for (const k of recentKeys) {
      if (typeof k === 'string' && valid.has(k) && !seen.has(k)) {
        seen.add(k);
        out.push(k);
        if (out.length === 5) return out;
      }
    }
  }
  for (const k of DEFAULT_RECENT_PAD) {
    if (valid.has(k) && !seen.has(k)) {
      seen.add(k);
      out.push(k);
      if (out.length === 5) return out;
    }
  }
  return out;
}

/* ------------------------------------------------------------------ *
 * Sprite rendering (CSS background-position) & dynamic 3D tag tinting
 * ------------------------------------------------------------------ */

const tintedCache = new Map();
let spritePromise = null;

function loadSpriteImage() {
  if (spritePromise) return spritePromise;
  spritePromise = new Promise((resolve) => {
    const img = new Image();
    img.decoding = 'async';
    img.onload = () => resolve(img);
    img.onerror = () => {
      spritePromise = null;
      resolve(null);
    };
    img.src = SPRITE_SRC;
  });
  return spritePromise;
}

function getTintedTagUrl(spriteImg, hex) {
  const key = hex.toLowerCase();
  if (tintedCache.has(key)) return tintedCache.get(key);
  if (!spriteImg) return null;
  try {
    const tileW = Math.round(spriteImg.naturalWidth / SPRITE_COLS) || 96;
    const tileH = spriteImg.naturalHeight || 96;
    const sx = CUSTOM_TILE_INDEX * tileW;
    const canvas = document.createElement('canvas');
    canvas.width = tileW;
    canvas.height = tileH;
    const ctx = canvas.getContext('2d');
    if (!ctx) return null;
    ctx.drawImage(spriteImg, sx, 0, tileW, tileH, 0, 0, tileW, tileH);
    const imgData = ctx.getImageData(0, 0, tileW, tileH);
    const d = imgData.data;
    const tr = parseInt(key.slice(1, 3), 16);
    const tg = parseInt(key.slice(3, 5), 16);
    const tb = parseInt(key.slice(5, 7), 16);

    for (let i = 0; i < d.length; i += 4) {
      if (d[i + 3] === 0) continue;
      const lum = (0.299 * d[i] + 0.587 * d[i + 1] + 0.114 * d[i + 2]) / 255;
      let r;
      let g;
      let b;
      if (lum < 0.72) {
        const f = lum / 0.72;
        r = tr * f;
        g = tg * f;
        b = tb * f;
      } else {
        const t = Math.min(1, (lum - 0.72) / 0.28) * 0.42;
        r = tr + (255 - tr) * t;
        g = tg + (255 - tg) * t;
        b = tb + (255 - tb) * t;
      }
      d[i] = Math.max(0, Math.min(255, Math.round(r)));
      d[i + 1] = Math.max(0, Math.min(255, Math.round(g)));
      d[i + 2] = Math.max(0, Math.min(255, Math.round(b)));
    }
    ctx.putImageData(imgData, 0, 0);
    const url = canvas.toDataURL('image/png');
    tintedCache.set(key, url);
    return url;
  } catch {
    return null;
  }
}

function createSpriteEl(tileIndex, size) {
  const span = document.createElement('span');
  span.className = 'grp-icon-sprite';
  span.style.width = `${size}px`;
  span.style.height = `${size}px`;
  span.style.setProperty('--grp-idx', String(tileIndex));
  span.setAttribute('aria-hidden', 'true');
  return span;
}

function createTintedImgEl(url, size) {
  const img = document.createElement('img');
  img.className = 'grp-icon-img';
  img.alt = '';
  img.decoding = 'async';
  img.draggable = false;
  img.width = size;
  img.height = size;
  img.setAttribute('aria-hidden', 'true');
  img.src = url;
  return img;
}

export function createGroupIcon(groupOrKey, options = {}) {
  const opts = typeof options === 'number' ? { size: options } : (options || {});
  const size = Number.isFinite(opts.size) && opts.size > 0 ? opts.size : 24;
  const isObj = groupOrKey !== null && typeof groupOrKey === 'object';
  const key = isObj ? String(groupOrKey.key || 'other') : String(groupOrKey || 'other');
  const isCustom = isObj ? (!groupOrKey.builtin || key.startsWith('custom:')) : key.startsWith('custom:');

  if (!isCustom) {
    const idx = BUILTIN_INDEX.has(key) ? BUILTIN_INDEX.get(key) : FALLBACK_OTHER_INDEX;
    return createSpriteEl(idx, size);
  }

  const hex = safeHexColor(isObj ? groupOrKey.color : opts.color).toLowerCase();
  const cached = tintedCache.get(hex);
  if (cached) return createTintedImgEl(cached, size);

  const placeholder = createSpriteEl(CUSTOM_TILE_INDEX, size);
  loadSpriteImage().then((spriteImg) => {
    const tintedUrl = getTintedTagUrl(spriteImg, hex);
    if (tintedUrl && placeholder.parentNode) {
      placeholder.replaceWith(createTintedImgEl(tintedUrl, size));
    }
  });
  return placeholder;
}

export function createGroupBadge(group, { size = 24, showTitle = false } = {}) {
  const grp = group || FALLBACK_OTHER;
  const badge = document.createElement('span');
  badge.className = `grp-badge${grp.builtin ? '' : ' is-custom'}`;
  badge.style.setProperty('--grp-color', safeHexColor(grp.color));
  if (showTitle) badge.title = grp.name;
  badge.appendChild(createGroupIcon(grp, { size }));
  return badge;
}
