// 央视频 7 天回看网关 · Cloudflare Worker 版
// 路由：
//   GET /                     或 /list.m3u8                        → 53 频道 M3U（自带 7 天 catchup 模板）
//   GET /<频道id>.m3u8                                             → 直播（302 跳央视频实时流）
//   GET /<频道id>.m3u8?playseek=20261225190000-20261225200000      → 回看（时移流）
// 兼容旧写法：/?ch=<频道id> 与 /?ch=list 亦可。
import { getPlayUrl, formatCST } from './proto.js';
import { CHANNELS, CATCHUP } from './channels.js';

const CORS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': '*',
  'Access-Control-Allow-Methods': 'GET,OPTIONS',
};
const WINDOW_SEC = 604800; // 7 天

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// 会话状态：优先用 Cloudflare Cache API（同 POP 内有效）；Node 本地测试时退回内存 Map。
const memState = new Map();
const HAS_CACHE = typeof caches !== 'undefined' && caches.default;

async function stateGet(key) {
  if (!HAS_CACHE) return memState.get(key) || null;
  try {
    const r = await caches.default.match(key);
    if (!r) return null;
    return await r.json();
  } catch (e) { return null; }
}
async function statePut(key, obj, ttl = 180) {
  if (!HAS_CACHE) { memState.set(key, obj); return; }
  try {
    await caches.default.put(key, new Response(JSON.stringify(obj), {
      headers: { 'Content-Type': 'application/json', 'Cache-Control': `max-age=${ttl}` },
    }));
  } catch (e) { /* ignore */ }
}

function cstToUnix(s) {
  const y = +s.slice(0, 4), mo = +s.slice(4, 6) - 1, d = +s.slice(6, 8);
  const h = +s.slice(8, 10), mi = +s.slice(10, 12), se = +s.slice(12, 14);
  return Math.floor(Date.UTC(y, mo, d, h - 8, mi, se) / 1000);
}
function text(code, msg) {
  return new Response(msg + '\n', {
    status: code,
    headers: { ...CORS, 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store' },
  });
}

function buildList(url) {
  const base = url.origin;
  let out = '#EXTM3U url-tvg="https://epg.zsdc.eu.org/t.xml.gz" x-tvg-url="https://epg.zsdc.eu.org/t.xml.gz"\n';
  for (const id of CATCHUP) {
    const c = CHANNELS[id];
    if (!c) continue;
    out += `#EXTINF:-1 tvg-id="${c.tvgId}" tvg-name="${c.name}" tvg-logo="${c.logo}" group-title="${c.group}" catchup="append" catchup-days="7" catchup-source="?playseek=\${(b)yyyyMMddHHmmss}-\${(e)yyyyMMddHHmmss}",${c.name}\n`;
    out += `${base}/${id}.m3u8\n`;
  }
  return new Response(out, {
    headers: { ...CORS, 'Content-Type': 'application/vnd.apple.mpegurl; charset=utf-8', 'Cache-Control': 'no-store' },
  });
}

async function handleLive(ch) {
  const r = await getPlayUrl(ch.cnlid, ch.pid, ch.defn, null);
  if (r.ok) {
    return new Response(null, { status: 302, headers: { ...CORS, Location: r.playurl, 'Cache-Control': 'no-store' } });
  }
  return text(502, `直播地址解析失败 iretcode=${r.iretcode} ${r.errinfo || ''}`);
}

async function handleCatchup(url, id, ch, playseek) {
  const m = /^(\d{14})-(\d{14})$/.exec(playseek);
  if (!m) return text(400, 'playseek 格式应为 yyyyMMddHHmmss-yyyyMMddHHmmss');
  const startTs = cstToUnix(m[1]);
  let endTs = cstToUnix(m[2]);
  if (!Number.isFinite(startTs) || !Number.isFinite(endTs)) return text(400, 'playseek 时间无效');
  const now = Math.floor(Date.now() / 1000);
  if (startTs > now + 60) return text(400, '回看起点不能晚于当前时间');
  if (now - startTs > WINDOW_SEC - 30) return text(416, '超出央视频 7 天回看窗口');
  if (endTs <= startTs) endTs = startTs + 3600;

  // 会话锚点：同一 (频道 + playseek) 首次请求时刻 t0，之后按真实流逝时间推进播放点
  const stateKey = `${url.origin}/__state/${id}/${m[1]}`;
  let st = await stateGet(stateKey);
  if (!st || (now - (st.t || 0)) > 120) st = { t0: now, t: now };
  st.t = now;
  await statePut(stateKey, st, 180);

  const elapsed = Math.max(0, now - st.t0);
  let target = startTs + elapsed;
  if (target > now - 15) target = now - 15; // 不越过直播边缘
  const seek2 = formatCST(target) + '-' + formatCST(Math.max(endTs, target + 3600));

  // 上游回看 CDN 偶发 503（"upstream connect error"），每个尝试都重新签一次名，
  // 并在 http / https 之间交替重试；失败退避递增。
  let lastErr = '';
  let got = null;
  for (let attempt = 0; attempt < 5 && !got; attempt++) {
    if (attempt) await sleep(200 + attempt * 250);
    const r = await getPlayUrl(ch.cnlid, ch.pid, ch.defn, target);
    if (!r.ok) {
      lastErr = `央视频回看接口: iretcode=${r.iretcode} ${r.errinfo || ''}`;
      continue;
    }
    if (!/playback/.test(r.playurl)) { lastErr = '央视频未返回回看地址'; continue; }
    const httpsUrl = r.playurl.replace(/^http:/, 'https:');
    const cands = attempt % 2 === 0 ? [r.playurl, httpsUrl] : [httpsUrl, r.playurl];
    for (const u of cands) {
      try {
        const resp = await fetch(u, { headers: { 'User-Agent': 'okhttp/3.12.1' } });
        if (resp.ok) {
          const txt = await resp.text();
          if (txt.includes('#EXTINF')) { got = { url: u, txt }; break; }
          lastErr = '上游回看列表为空';
        } else {
          lastErr = '上游回看列表 HTTP ' + resp.status;
        }
      } catch (e) {
        lastErr = '拉取回看列表异常: ' + String(e);
      }
    }
  }
  if (!got) return text(503, lastErr + '，请稍后重试');

  // 相对分片地址补全为绝对地址
  const base = got.url.slice(0, got.url.lastIndexOf('/') + 1);
  const out = [];
  for (const raw of got.txt.trim().split(/\r?\n/)) {
    const t = raw.trim();
    if (!t) continue;
    if (t[0] === '#') out.push(t);
    else out.push(t.startsWith('http') ? t : base + t);
  }
  return new Response(out.join('\n') + '\n', {
    headers: { ...CORS, 'Content-Type': 'application/vnd.apple.mpegurl; charset=utf-8', 'Cache-Control': 'no-store' },
  });
}

export default {
  async fetch(request) {
    const url = new URL(request.url);
    if (request.method === 'OPTIONS') return new Response(null, { status: 204, headers: CORS });
    if (url.pathname === '/health') {
      return new Response(JSON.stringify({ ok: true, channels: CATCHUP.length }), {
        headers: { ...CORS, 'Content-Type': 'application/json' },
      });
    }

    let id = '';
    const pm = /^\/([a-z0-9]+)\.m3u8?$/i.exec(url.pathname);
    if (pm) id = pm[1].toLowerCase();
    const qch = (url.searchParams.get('ch') || '').toLowerCase();
    if (qch) id = qch;

    if (!id || id === 'list') return buildList(url);
    const ch = CHANNELS[id];
    if (!ch) return text(404, '未知频道: ' + id);

    const playseek = url.searchParams.get('playseek') || '';
    if (!playseek) return handleLive(ch);
    return handleCatchup(url, id, ch, playseek);
  },
};
