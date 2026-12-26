// 央视频 bkliveinfo 协议（由 ysp-gateway/yspios_lib.php 1:1 移植）
// 纯 Web API（fetch / crypto.getRandomValues / btoa），Cloudflare Workers 与 Node 18+ 通用。

const TEA_CKEY = hexToBytes('59b2f7cf725ef43c34fdd7c123411ed3');
const GUARD_TEA_KEY = hexToBytes('110DBEC10C23E7D2E56A1CAD6914EF1B');
const XOR_KEY = new Uint8Array([0x84, 0x2e, 0xed, 0x08, 0xf0, 0x66, 0xe6, 0xea, 0x48, 0xb4, 0xca, 0xa9, 0x91, 0xed, 0x6f, 0xf3]);
const GUARD_XOR_KEY = new Uint8Array([0xb3, 0xc9, 0x53, 0xa0, 0x69, 0x13, 0xad, 0x4d]);
const STD_ALPHA = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=';
const CUST_ALPHA = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-=';
const TE = new TextEncoder();

function hexToBytes(h) {
  const out = new Uint8Array(h.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(h.substr(i * 2, 2), 16);
  return out;
}
function bytesToHex(b) {
  let s = '';
  for (let i = 0; i < b.length; i++) s += b[i].toString(16).padStart(2, '0');
  return s;
}
function concat(...arrs) {
  let n = 0;
  for (const a of arrs) n += a.length;
  const out = new Uint8Array(n);
  let p = 0;
  for (const a of arrs) { out.set(a, p); p += a.length; }
  return out;
}
function u16(v) { return new Uint8Array([(v >>> 8) & 255, v & 255]); }
function u32(v) { return new Uint8Array([(v >>> 24) & 255, (v >>> 16) & 255, (v >>> 8) & 255, v & 255]); }
function strBytes(s) { return TE.encode(String(s)); }
function str16(s) { const b = strBytes(s); return concat(u16(b.length), b); }
function randInt(n) {
  const a = new Uint32Array(1);
  crypto.getRandomValues(a);
  return a[0] % n;
}
function randHex(n) { // 长度 n 的小写十六进制串（n 个字符）
  let s = '';
  for (let i = 0; i < n; i++) s += randInt(16).toString(16);
  return s;
}

// 31 位签名：sig = sig * 0x83 + byte (mod 2^31)
function calcSignature(bytes) {
  let hi = 0, lo = 0;
  for (let i = 0; i < bytes.length; i++) {
    lo = lo * 0x83;
    const carry = lo >>> 16;
    lo &= 0xffff;
    hi = (hi * 0x83 + carry) & 0x7fff;
    lo += bytes[i] & 0xff;
    if (lo >= 0x10000) { lo -= 0x10000; hi++; }
    hi &= 0x7fff;
  }
  return ((hi << 16) | lo) >>> 0;
}

// 自定义 Base64：标准字母表 -> 自定义（+→-，/→_），去掉尾部 =
function customEncode(bytes) {
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  let enc = btoa(bin);
  let out = '';
  for (let i = 0; i < enc.length; i++) {
    const ch = enc[i];
    const idx = STD_ALPHA.indexOf(ch);
    out += idx >= 0 ? CUST_ALPHA[idx] : ch;
  }
  return out.replace(/=+$/, '');
}

// TEA-ECB 单块（8 字节，16 轮，big-endian）
function teaEncryptECB(block, key) {
  const dv = new DataView(block.buffer, block.byteOffset, 8);
  const kd = new DataView(key.buffer, key.byteOffset, 16);
  let y = dv.getUint32(0), z = dv.getUint32(4);
  const k0 = kd.getUint32(0), k1 = kd.getUint32(4), k2 = kd.getUint32(8), k3 = kd.getUint32(12);
  let sum = 0;
  const delta = 0x9e3779b9;
  for (let i = 0; i < 16; i++) {
    sum = (sum + delta) >>> 0;
    y = (y + ((((z << 4) >>> 0) + k0) ^ (z + sum) ^ (((z >>> 5) >>> 0) + k1))) >>> 0;
    z = (z + ((((y << 4) >>> 0) + k2) ^ (y + sum) ^ (((y >>> 5) >>> 0) + k3))) >>> 0;
  }
  const out = new Uint8Array(8);
  const odv = new DataView(out.buffer);
  odv.setUint32(0, y);
  odv.setUint32(4, z);
  return out;
}

// 类 CBC 对称加密（与 PHP oiSymmetryEncrypt2 相同结构）
function symmetryEncrypt(input, key) {
  const nIn = input.length;
  let nPad = (nIn + 1 + 2 + 7) % 8;
  if (nPad) nPad = 8 - nPad;
  const out = [];
  let src = new Uint8Array(8);
  src[0] = (randInt(256) & 0xf8) | nPad;
  let srcI = 1;
  while (nPad) { src[srcI++] = randInt(256); nPad--; }
  let ivPlain = new Uint8Array(8), ivCrypt = new Uint8Array(8);
  const flush = () => {
    for (let j = 0; j < 8; j++) src[j] ^= ivCrypt[j];
    const tmp = teaEncryptECB(src, key);
    for (let j = 0; j < 8; j++) tmp[j] ^= ivPlain[j];
    ivPlain = src.slice();
    ivCrypt = tmp.slice();
    for (let j = 0; j < 8; j++) out.push(tmp[j]);
    srcI = 0;
  };
  // 盐
  let i = 0;
  while (i < 2) {
    if (srcI < 8) { src[srcI++] = randInt(256); i++; }
    if (srcI === 8) flush();
  }
  // 正文
  let p = 0, remain = nIn;
  while (remain) {
    if (srcI < 8) { src[srcI++] = input[p++]; remain--; }
    if (srcI === 8) flush();
  }
  // 7 个零
  i = 0;
  while (i < 7) {
    if (srcI < 8) { src[srcI++] = 0; i++; }
    if (srcI === 8) flush();
  }
  // 尾巴
  if (srcI > 0) {
    for (let j = srcI; j < 8; j++) src[j] = 0;
    for (let j = 0; j < 8; j++) src[j] ^= ivCrypt[j];
    const tmp = teaEncryptECB(src, key);
    for (let j = 0; j < 8; j++) tmp[j] ^= ivPlain[j];
    for (let j = 0; j < 8; j++) out.push(tmp[j]);
  }
  return new Uint8Array(out);
}

function guardLastFive(v) {
  const s = String(v);
  return s.length >= 5 ? s.slice(-5) : '';
}

// ck_guard_time
function generateCkGuardTime(timestamp, guid) {
  const body = concat(
    u32(timestamp),
    str16(guardLastFive(guid)),
    str16(guardLastFive('null')),
    str16(guardLastFive('null')),
    str16('-1')
  );
  const plain = concat(u16(body.length), body);
  const checksum = calcSignature(plain);
  const enc = concat(symmetryEncrypt(plain, GUARD_TEA_KEY), u32(checksum));
  for (let i = 0; i < enc.length; i++) enc[i] ^= GUARD_XOR_KEY[i & 7];
  return bytesToHex(enc).toUpperCase();
}

function encryptDataToCKey(data) {
  const checksum = calcSignature(data);
  const enc = concat(symmetryEncrypt(data, TEA_CKEY), u32(checksum));
  for (let i = 0; i < enc.length; i++) enc[i] ^= XOR_KEY[i & 0xf];
  return '--01' + customEncode(enc);
}

function buildPacket(p) {
  const parts = [
    hexToBytes('0000004200000004000004d2'),
    u32(p.Platform), u32(0), u32(p.Timestamp),
    str16(p.Sdtfrom), str16(p.randFlag), str16(p.appVer), str16(p.vid), str16(p.guid),
    u32(1), u32(1),
    str16('2622783A'), str16('nil'), str16(p.uuid4), str16('nil'),
    str16('v0.1.000'), str16('com.cctv.yangshipin.app.iphone'), str16('4330403'),
    str16('ex_json_bus'), str16('ex_json_vs'), str16(p.ck_guard_time),
  ];
  const data = concat(...parts);
  const buf = concat(u16(data.length), data);
  const sig = calcSignature(buf);
  buf[18] = (sig >>> 24) & 255;
  buf[19] = (sig >>> 16) & 255;
  buf[20] = (sig >>> 8) & 255;
  buf[21] = sig & 255;
  return buf;
}

function generateCKey(cnlid, timestamp) {
  const guid = randHex(32);
  const guard = generateCkGuardTime(timestamp, guid);
  const params = {
    Platform: 4330403,
    Timestamp: timestamp,
    Sdtfrom: 'dcgh',
    vid: cnlid,
    guid: guid,
    appVer: 'V8.22.1035.3031',
    randFlag: '_zj1A5Gh6QYcxWjIUGos2w==',
    uuid4: '57eab0c4-2c58-44c6-8ae9-dd2757525dc5',
    ck_guard_time: guard,
  };
  const buffer = buildPacket(params);
  return { ckey: encryptDataToCKey(buffer), guid };
}

function flowId() {
  const f = (n) => randInt(n).toString(16).padStart(4, '0').toUpperCase();
  return `${f(65536)}${f(65536)}-${f(65536)}-${(0x4000 | randInt(0x1000)).toString(16)}-${(0x8000 | randInt(0x4000)).toString(16)}-${f(65536)}${f(65536)}${f(65536)}_4330403`;
}

export function formatCST(ts) {
  const d = new Date((ts + 8 * 3600) * 1000);
  const p = (n) => String(n).padStart(2, '0');
  return `${d.getUTCFullYear()}${p(d.getUTCMonth() + 1)}${p(d.getUTCDate())}${p(d.getUTCHours())}${p(d.getUTCMinutes())}${p(d.getUTCSeconds())}`;
}

async function callApi(cnlid, livepid, defn, playbackTs) {
  const timestamp = Math.floor(Date.now() / 1000);
  const { ckey, guid } = generateCKey(cnlid, timestamp);
  const q = new URLSearchParams({
    atime: '120', livepid: String(livepid), cnlid: String(cnlid),
    appVer: 'V8.22.1035.3031', app_version: '300090', caplv: '1', cmd: '2',
    defn: String(defn), device: 'iPhone', encryptVer: '4.2', getpreviewinfo: '0',
    hevclv: '33', lang: 'zh-Hans_JP', livequeue: '0', logintype: '1',
    nettype: '1', newnettype: '1', newplatform: '4330403', platform: '4330403',
    sdtfrom: 'v3021', spacode: '23', spaudio: '1', spdemuxer: '6', spdrm: '2',
    spdynamicrange: '7', spflv: '1', spflvaudio: '1', sphdrfps: '60', sphttps: '0',
    spvcode: 'MSgzMDoyMTYwLDYwOjIxNjB8MzA6MjE2MCw2MDoyMTYwKTsyKDMwOjIxNjAsNjA6MjE2MHwzMDoyMTYwLDYwOjIxNjAp',
    spvideo: '4', stream: '1', system: '1', sysver: 'ios18.2.1', uhd_flag: '4',
    cKey: ckey, guid: guid, fntick: String(timestamp), flowid: flowId(),
    playbacktime: playbackTs === null || playbackTs === undefined ? '0' : String(playbackTs),
  });
  const res = await fetch('https://bkliveinfo.ysp.cctv.cn?' + q.toString(), {
    headers: { 'User-Agent': 'qqlive', Accept: 'application/json' },
  });
  const text = await res.text();
  let data;
  try { data = JSON.parse(text); } catch (e) {
    return { ok: false, error: 'invalid json', http: res.status, raw: text.slice(0, 200) };
  }
  if (data && data.iretcode === 0 && data.playurl) {
    return { ok: true, playurl: data.playurl, raw: data };
  }
  return { ok: false, iretcode: data && data.iretcode, errinfo: data && data.errinfo, raw: data };
}

/**
 * 解析播放地址。
 * @param {string} cnlid 频道 cnlid
 * @param {string} livepid livepid
 * @param {string} defn  清晰度（fhd/shd）
 * @param {number|null} playbackTs 回看起点（Unix 秒）；null 为直播
 */
export async function getPlayUrl(cnlid, livepid, defn, playbackTs = null) {
  return callApi(cnlid, livepid, defn, playbackTs);
}
