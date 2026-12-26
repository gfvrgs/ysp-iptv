// Netlify Functions v2 适配层：把整站路由交给 src/index.js（与 Cloudflare Worker 同一份代码）
// Cloudflare 被安全验证挡住时改用 Netlify 部署用；同一个网址即可填进播放器。
import { getPlayUrl } from '../../src/proto.js';
import { CHANNELS, CATCHUP } from '../../src/channels.js';

const mem = new Map();

async function stateGet(key) {
  return mem.get(key) || null;
}
async function statePut(key, obj) {
  mem.set(key, obj);
  if (mem.size > 500) mem.delete(mem.keys().next().value);
}

function cstToUnix(s) {
  const y = +s.slice(0, 4), mo = +s.slice(4, 6) - 1, d = +s.slice(6, 8);
  const h = +s.slice(8, 10), mi = +s.slice(10, 12), se = +s.slice(12, 14);
  return Math.floor(Date.UTC(y, mo, d, h - 8, mi, se) / 1000);
}

// 本地单独实现回看（不依赖 Worker 的 caches），协议与 src/index.js 完全一致
export default async function handler(request) {
  const u = new URL(request.url);
  const proto = request.headers.get('x-forwarded-proto') || 'https';
  const host = request.headers.get('x-forwarded-host') || request.headers.get('host') || u.host;
  const url = new URL(`${proto}://${host}${u.pathname}${u.search}`);

  const CORS = {
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Headers': '*',
    'Access-Control-Allow-Methods': 'GET,OPTIONS',
  };
  const text = (code, msg) => new Response(msg + '\n', { status: code, headers: { ...CORS, 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store' } });
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
  const now = Math.floor(Date.now() / 1000);

  let id = '';
  const pm = /^\/([a-z0-9]+)\.m3u8?$/i.exec(url.pathname);
  if (pm) id = pm[1].toLowerCase();
  const qch = (url.searchParams.get('ch') || '').toLowerCase();
  if (qch) id = qch;

  // 列表
  if (!id || id === 'list') {
    let out = '#EXTM3U url-tvg="https://epg.zsdc.eu.org/t.xml.gz" x-tvg-url="https://epg.zsdc.eu.org/t.xml.gz"\n';
    for (const cid of CATCHUP) {
      const c = CHANNELS[cid];
      if (!c) continue;
      out += `#EXTINF:-1 tvg-id="${c.tvgId}" tvg-name="${c.name}" tvg-logo="${c.logo}" group-title="${c.group}" catchup="append" catchup-days="7" catchup-source="?playseek=\${(b)yyyyMMddHHmmss}-\${(e)yyyyMMddHHmmss}",${c.name}\n`;
      out += `${url.origin}/${cid}.m3u8\n`;
    }
    return new Response(out, { headers: { ...CORS, 'Content-Type': 'application/vnd.apple.mpegurl; charset=utf-8', 'Cache-Control': 'no-store' } });
  }

  const ch = CHANNELS[id];
  if (!ch) return text(404, '未知频道: ' + id);

  const playseek = url.searchParams.get('playseek') || '';
  // 直播
  if (!playseek) {
    const r = await getPlayUrl(ch.cnlid, ch.pid, ch.defn, null);
    if (r.ok) return new Response(null, { status: 302, headers: { ...CORS, Location: r.playurl, 'Cache-Control': 'no-store' } });
    return text(502, `直播地址解析失败 iretcode=${r.iretcode} ${r.errinfo || ''}`);
  }

  // 回看
  const m = /^(\d{14})-(\d{14})$/.exec(playseek);
  if (!m) return text(400, 'playseek 格式应为 yyyyMMddHHmmss-yyyyMMddHHmmss');
  const startTs = cstToUnix(m[1]);
  let endTs = cstToUnix(m[2]);
  if (!Number.isFinite(startTs) || !Number.isFinite(endTs)) return text(400, 'playseek 时间无效');
  if (startTs > now + 60) return text(400, '回看起点不能晚于当前时间');
  if (now - startTs > 604800 - 30) return text(416, '超出央视频 7 天回看窗口');
  if (endTs <= startTs) endTs = startTs + 3600;

  const key = `${id}/${m[1]}`;
  let st = await stateGet(key);
  if (!st || (now - (st.t || 0)) > 120) st = { t0: now, t: now };
  st.t = now;
  await statePut(key, st);

  const elapsed = Math.max(0, now - st.t0);
  let target = startTs + elapsed;
  if (target > now - 15) target = now - 15;

  let lastErr = '';
  let got = null;
  for (let attempt = 0; attempt < 5 && !got; attempt++) {
    if (attempt) await sleep(200 + attempt * 250);
    const r = await getPlayUrl(ch.cnlid, ch.pid, ch.defn, target);
    if (!r.ok) { lastErr = `央视频回看接口: iretcode=${r.iretcode} ${r.errinfo || ''}`; continue; }
    if (!/playback/.test(r.playurl)) { lastErr = '央视频未返回回看地址'; continue; }
    const httpsUrl = r.playurl.replace(/^http:/, 'https:');
    const cands = attempt % 2 === 0 ? [r.playurl, httpsUrl] : [httpsUrl, r.playurl];
    for (const cand of cands) {
      try {
        const resp = await fetch(cand, { headers: { 'User-Agent': 'okhttp/3.12.1' } });
        if (resp.ok) {
          const txt = await resp.text();
          if (txt.includes('#EXTINF')) { got = { url: cand, txt }; break; }
          lastErr = '上游回看列表为空';
        } else lastErr = '上游回看列表 HTTP ' + resp.status;
      } catch (e) { lastErr = '拉取回看列表异常: ' + String(e); }
    }
  }
  if (!got) return text(503, lastErr + '，请稍后重试');

  const base = got.url.slice(0, got.url.lastIndexOf('/') + 1);
  const lines = [];
  for (const raw of got.txt.trim().split(/\r?\n/)) {
    const t = raw.trim();
    if (!t) continue;
    lines.push(t[0] === '#' ? t : (t.startsWith('http') ? t : base + t));
  }
  return new Response(lines.join('\n') + '\n', {
    headers: { ...CORS, 'Content-Type': 'application/vnd.apple.mpegurl; charset=utf-8', 'Cache-Control': 'no-store' },
  });
}

export const config = { path: '/*' };
