// ysp-iptv 单文件版（由 src/*.js 合并生成，供 Cloudflare 控制台在线编辑器 / 单文件部署用）
// 路由：/ 或 /list.m3u8 列表；/<频道id>.m3u8 直播302；/<频道id>.m3u8?playseek=起-止 回看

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

function formatCST(ts) {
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
async function getPlayUrl(cnlid, livepid, defn, playbackTs = null) {
  return callApi(cnlid, livepid, defn, playbackTs);
}

// 由 ysp-gateway/channels.php + meta.json 生成，勿手改
const CHANNELS = {
"cctv1": {
"cnlid": "2024078201",
"pid": "600001859",
"defn": "fhd",
"name": "CCTV-1 综合",
"tvgId": "CCTV1",
"logo": "https://garysclub.sharewithyou.dpdns.org/logos/ysp-live-logos/cctv1.png",
"group": "央视"
},
"cctv2": {
"cnlid": "2024075401",
"pid": "600001800",
"defn": "fhd",
"name": "CCTV-2 财经",
"tvgId": "CCTV2",
"logo": "https://garysclub.sharewithyou.dpdns.org/logos/ysp-live-logos/cctv2.png",
"group": "央视"
},
"cctv3": {
"cnlid": "2024068501",
"pid": "600001801",
"defn": "fhd",
"name": "CCTV-3 综艺",
"tvgId": "CCTV3",
"logo": "https://garysclub.sharewithyou.dpdns.org/logos/ysp-live-logos/cctv3.png",
"group": "央视"
},
"cctv4": {
"cnlid": "2029797101",
"pid": "600001814",
"defn": "fhd",
"name": "CCTV-4 中文国际",
"tvgId": "CCTV4",
"logo": "https://garysclub.sharewithyou.dpdns.org/logos/ysp-live-logos/cctv4.png",
"group": "央视"
},
"cctv5": {
"cnlid": "2024078401",
"pid": "600001818",
"defn": "fhd",
"name": "CCTV-5 体育",
"tvgId": "CCTV5",
"logo": "https://garysclub.sharewithyou.dpdns.org/logos/ysp-live-logos/cctv5.png",
"group": "央视"
},
"cctv5p": {
"cnlid": "2024078001",
"pid": "600001817",
"defn": "fhd",
"name": "CCTV-5+ 体育赛事",
"tvgId": "CCTV5+",
"logo": "https://garysclub.sharewithyou.dpdns.org/logos/ysp-live-logos/cctv5p.png",
"group": "央视"
},
"cctv6": {
"cnlid": "2013693901",
"pid": "600108442",
"defn": "fhd",
"name": "CCTV-6 电影",
"tvgId": "CCTV6",
"logo": "https://garysclub.sharewithyou.dpdns.org/logos/ysp-live-logos/cctv6.png",
"group": "央视"
},
"cctv7": {
"cnlid": "2024072001",
"pid": "600004092",
"defn": "fhd",
"name": "CCTV-7 国防军事",
"tvgId": "CCTV7",
"logo": "https://garysclub.sharewithyou.dpdns.org/logos/ysp-live-logos/cctv7.png",
"group": "央视"
},
"cctv8": {
"cnlid": "2029793001",
"pid": "600001803",
"defn": "fhd",
"name": "CCTV-8 电视剧",
"tvgId": "CCTV8",
"logo": "https://garysclub.sharewithyou.dpdns.org/logos/ysp-live-logos/cctv8.png",
"group": "央视"
},
"cctv9": {
"cnlid": "2024078601",
"pid": "600004078",
"defn": "fhd",
"name": "CCTV-9 纪录",
"tvgId": "CCTV9",
"logo": "https://garysclub.sharewithyou.dpdns.org/logos/ysp-live-logos/cctv9.png",
"group": "央视"
},
"cctv10": {
"cnlid": "2024078701",
"pid": "600001805",
"defn": "fhd",
"name": "CCTV-10 科教",
"tvgId": "CCTV10",
"logo": "https://garysclub.sharewithyou.dpdns.org/logos/ysp-live-logos/cctv10.png",
"group": "央视"
},
"cctv11": {
"cnlid": "2027248701",
"pid": "600001806",
"defn": "fhd",
"name": "CCTV-11 戏曲",
"tvgId": "CCTV11",
"logo": "https://garysclub.sharewithyou.dpdns.org/logos/ysp-live-logos/cctv11.png",
"group": "央视"
},
"cctv12": {
"cnlid": "2027248801",
"pid": "600001807",
"defn": "fhd",
"name": "CCTV-12 社会与法",
"tvgId": "CCTV12",
"logo": "https://garysclub.sharewithyou.dpdns.org/logos/ysp-live-logos/cctv12.png",
"group": "央视"
},
"cctv13": {
"cnlid": "2029797201",
"pid": "600001811",
"defn": "fhd",
"name": "CCTV-13 新闻",
"tvgId": "CCTV13",
"logo": "https://garysclub.sharewithyou.dpdns.org/logos/ysp-live-logos/cctv13.png",
"group": "央视"
},
"cctv14": {
"cnlid": "2027248901",
"pid": "600001809",
"defn": "fhd",
"name": "CCTV-14 少儿",
"tvgId": "CCTV14",
"logo": "https://garysclub.sharewithyou.dpdns.org/logos/ysp-live-logos/cctv14.png",
"group": "央视"
},
"cctv15": {
"cnlid": "2027249001",
"pid": "600001815",
"defn": "fhd",
"name": "CCTV-15 音乐",
"tvgId": "CCTV15",
"logo": "https://garysclub.sharewithyou.dpdns.org/logos/ysp-live-logos/cctv15.png",
"group": "央视"
},
"cctv16": {
"cnlid": "2027249101",
"pid": "600098637",
"defn": "fhd",
"name": "CCTV-16 奥林匹克",
"tvgId": "CCTV16",
"logo": "https://garysclub.sharewithyou.dpdns.org/logos/ysp-live-logos/cctv16.png",
"group": "央视"
},
"cctv164k": {
"cnlid": "2027249301",
"pid": "600099502",
"defn": "fhd",
"name": "CCTV-16 4K",
"tvgId": "CCTV16",
"logo": "https://garysclub.sharewithyou.dpdns.org/logos/ysp-live-logos/cctv164k.png",
"group": "央视"
},
"cctv17": {
"cnlid": "2027249401",
"pid": "600001810",
"defn": "fhd",
"name": "CCTV-17 农业农村",
"tvgId": "CCTV17",
"logo": "https://garysclub.sharewithyou.dpdns.org/logos/ysp-live-logos/cctv17.png",
"group": "央视"
},
"cctv4k": {
"cnlid": "2029810301",
"pid": "600002264",
"defn": "fhd",
"name": "CCTV-4K 超高清",
"tvgId": "CCTV4K",
"logo": "https://garysclub.sharewithyou.dpdns.org/logos/ysp-live-logos/cctv4k.png",
"group": "央视"
},
"cctv8k": {
"cnlid": "2026774101",
"pid": "600156816",
"defn": "fhd",
"name": "CCTV-8K",
"tvgId": "CCTV-8K",
"logo": "https://garysclub.sharewithyou.dpdns.org/logos/ysp-live-logos/cctv8k.png",
"group": "央视"
},
"cgtn": {
"cnlid": "2024181701",
"pid": "600014550",
"defn": "fhd",
"name": "CGTN 英语",
"tvgId": "CGTN英语",
"logo": "https://garysclub.sharewithyou.dpdns.org/logos/ysp-live-logos/cgtn.png",
"group": "央视"
},
"cgtnfy": {
"cnlid": "2024181801",
"pid": "600084704",
"defn": "fhd",
"name": "CGTN 法语",
"tvgId": "CGTN法语",
"logo": "https://garysclub.sharewithyou.dpdns.org/logos/ysp-live-logos/cgtnfr.png",
"group": "央视"
},
"cgtney": {
"cnlid": "2024181901",
"pid": "600084758",
"defn": "fhd",
"name": "CGTN 俄语",
"tvgId": "CGTN俄语",
"logo": "https://garysclub.sharewithyou.dpdns.org/logos/ysp-live-logos/cgtnru.png",
"group": "央视"
},
"cgtnalby": {
"cnlid": "2024182001",
"pid": "600084782",
"defn": "fhd",
"name": "CGTN 阿拉伯语",
"tvgId": "CGTN阿语",
"logo": "https://garysclub.sharewithyou.dpdns.org/logos/ysp-live-logos/cgtnar.png",
"group": "央视"
},
"cgtnxby": {
"cnlid": "2024182101",
"pid": "600084744",
"defn": "fhd",
"name": "CGTN 西班牙语",
"tvgId": "CGTN西语",
"logo": "https://garysclub.sharewithyou.dpdns.org/logos/ysp-live-logos/cgtnes.png",
"group": "央视"
},
"cgtnwyjl": {
"cnlid": "2024182301",
"pid": "600084781",
"defn": "fhd",
"name": "CGTN 外语纪录",
"tvgId": "CGTN纪录",
"logo": "https://garysclub.sharewithyou.dpdns.org/logos/ysp-live-logos/cgtndoc.png",
"group": "央视"
},
"cctvfyjc": {
"cnlid": "2025637103",
"pid": "600099658",
"defn": "shd",
"name": "CCTV 风云剧场",
"tvgId": "CCTV风云剧场",
"logo": "https://garysclub.sharewithyou.dpdns.org/logos/ysp-live-logos/cctvfyjc.png",
"group": "央视"
},
"cctvdyjc": {
"cnlid": "2026874203",
"pid": "600099655",
"defn": "shd",
"name": "CCTV 第一剧场",
"tvgId": "CCTV第一剧场",
"logo": "https://garysclub.sharewithyou.dpdns.org/logos/ysp-live-logos/cctvdyjc.png",
"group": "央视"
},
"cctvhjjc": {
"cnlid": "2026874303",
"pid": "600099620",
"defn": "shd",
"name": "CCTV 怀旧剧场",
"tvgId": "CCTV怀旧剧场",
"logo": "https://garysclub.sharewithyou.dpdns.org/logos/ysp-live-logos/cctvhjjc.png",
"group": "央视"
},
"cctvsjdl": {
"cnlid": "2026874403",
"pid": "600099637",
"defn": "shd",
"name": "CCTV 世界地理",
"tvgId": "CCTV 世界地理",
"logo": "",
"group": "其他"
},
"cctvfyyy": {
"cnlid": "2026874503",
"pid": "600099660",
"defn": "shd",
"name": "CCTV 风云音乐",
"tvgId": "CCTV 风云音乐",
"logo": "",
"group": "其他"
},
"cctvbqkj": {
"cnlid": "2026874603",
"pid": "600099649",
"defn": "shd",
"name": "CCTV 兵器科技",
"tvgId": "CCTV 兵器科技",
"logo": "",
"group": "其他"
},
"cctvfyzq": {
"cnlid": "2026966203",
"pid": "600099636",
"defn": "shd",
"name": "CCTV 风云足球",
"tvgId": "CCTV 风云足球",
"logo": "",
"group": "其他"
},
"cctvgeqwq": {
"cnlid": "2026874703",
"pid": "600099659",
"defn": "shd",
"name": "CCTV 高尔夫·网球",
"tvgId": "CCTV 高尔夫·网球",
"logo": "",
"group": "其他"
},
"cctvnxss": {
"cnlid": "2026874803",
"pid": "600099650",
"defn": "shd",
"name": "CCTV 女性时尚",
"tvgId": "CCTV 女性时尚",
"logo": "",
"group": "其他"
},
"cctvyswhjp": {
"cnlid": "2026874903",
"pid": "600099653",
"defn": "shd",
"name": "CCTV 央视文化精品",
"tvgId": "CCTV 央视文化精品",
"logo": "",
"group": "其他"
},
"cctvystq": {
"cnlid": "2026875003",
"pid": "600099652",
"defn": "shd",
"name": "CCTV 央视台球",
"tvgId": "CCTV 央视台球",
"logo": "",
"group": "其他"
},
"cctvdszn": {
"cnlid": "2026875103",
"pid": "600099656",
"defn": "shd",
"name": "CCTV 电视指南",
"tvgId": "CCTV 电视指南",
"logo": "",
"group": "其他"
},
"cctvwsjk": {
"cnlid": "2025637003",
"pid": "600099651",
"defn": "shd",
"name": "CCTV 卫生健康",
"tvgId": "CCTV 卫生健康",
"logo": "",
"group": "其他"
},
"bjws": {
"cnlid": "2024052703",
"pid": "600002309",
"defn": "fhd",
"name": "北京卫视",
"tvgId": "北京卫视",
"logo": "https://garysclub.sharewithyou.dpdns.org/logos/ysp-live-logos/bjws.png",
"group": "卫视"
},
"jsws": {
"cnlid": "2024171103",
"pid": "600002521",
"defn": "fhd",
"name": "江苏卫视",
"tvgId": "江苏卫视",
"logo": "https://garysclub.sharewithyou.dpdns.org/logos/ysp-live-logos/jsws.png",
"group": "卫视"
},
"dfws": {
"cnlid": "2024054503",
"pid": "600002483",
"defn": "fhd",
"name": "东方卫视",
"tvgId": "东方卫视",
"logo": "https://garysclub.sharewithyou.dpdns.org/logos/ysp-live-logos/dfws.png",
"group": "卫视"
},
"zjws": {
"cnlid": "2024054703",
"pid": "600002520",
"defn": "fhd",
"name": "浙江卫视",
"tvgId": "浙江卫视",
"logo": "https://garysclub.sharewithyou.dpdns.org/logos/ysp-live-logos/zjws.png",
"group": "卫视"
},
"hnws": {
"cnlid": "2024054803",
"pid": "600002475",
"defn": "fhd",
"name": "湖南卫视",
"tvgId": "湖南卫视",
"logo": "https://garysclub.sharewithyou.dpdns.org/logos/ysp-live-logos/hnws.png",
"group": "卫视"
},
"hbws": {
"cnlid": "2024171203",
"pid": "600002508",
"defn": "fhd",
"name": "湖北卫视",
"tvgId": "湖北卫视",
"logo": "https://garysclub.sharewithyou.dpdns.org/logos/ysp-live-logos/hbws.png",
"group": "卫视"
},
"gdws": {
"cnlid": "2024060903",
"pid": "600002485",
"defn": "fhd",
"name": "广东卫视",
"tvgId": "广东卫视",
"logo": "https://garysclub.sharewithyou.dpdns.org/logos/ysp-live-logos/gdws.png",
"group": "卫视"
},
"gxws": {
"cnlid": "2024060703",
"pid": "600002509",
"defn": "fhd",
"name": "广西卫视",
"tvgId": "广西卫视",
"logo": "https://garysclub.sharewithyou.dpdns.org/logos/ysp-live-logos/gxws.png",
"group": "卫视"
},
"hljws": {
"cnlid": "2029797003",
"pid": "600002498",
"defn": "fhd",
"name": "黑龙江卫视",
"tvgId": "黑龙江卫视",
"logo": "https://garysclub.sharewithyou.dpdns.org/logos/ysp-live-logos/hljws.png",
"group": "卫视"
},
"hnws2": {
"cnlid": "2024055603",
"pid": "600002506",
"defn": "fhd",
"name": "海南卫视",
"tvgId": "海南卫视",
"logo": "https://garysclub.sharewithyou.dpdns.org/logos/ysp-live-logos/hainanws.png",
"group": "卫视"
},
"cqws": {
"cnlid": "2024061103",
"pid": "600002531",
"defn": "fhd",
"name": "重庆卫视",
"tvgId": "重庆卫视",
"logo": "https://garysclub.sharewithyou.dpdns.org/logos/ysp-live-logos/cqws.png",
"group": "卫视"
},
"szws": {
"cnlid": "2024061303",
"pid": "600002481",
"defn": "fhd",
"name": "深圳卫视",
"tvgId": "深圳卫视",
"logo": "https://garysclub.sharewithyou.dpdns.org/logos/ysp-live-logos/szws.png",
"group": "卫视"
},
"scws": {
"cnlid": "2024061403",
"pid": "600002516",
"defn": "fhd",
"name": "四川卫视",
"tvgId": "四川卫视",
"logo": "https://garysclub.sharewithyou.dpdns.org/logos/ysp-live-logos/scws.png",
"group": "卫视"
},
"henanws": {
"cnlid": "2029797303",
"pid": "600002525",
"defn": "fhd",
"name": "河南卫视",
"tvgId": "河南卫视",
"logo": "https://garysclub.sharewithyou.dpdns.org/logos/ysp-live-logos/henanws.png",
"group": "卫视"
},
"fjdnhz": {
"cnlid": "2024061503",
"pid": "600002484",
"defn": "fhd",
"name": "福建东南卫视",
"tvgId": "东南卫视",
"logo": "https://garysclub.sharewithyou.dpdns.org/logos/ysp-live-logos/dnws.png",
"group": "卫视"
},
"gzhws": {
"cnlid": "2024061603",
"pid": "600002490",
"defn": "fhd",
"name": "贵州卫视",
"tvgId": "贵州卫视",
"logo": "https://garysclub.sharewithyou.dpdns.org/logos/ysp-live-logos/gzws.png",
"group": "卫视"
},
"jxws": {
"cnlid": "2024061703",
"pid": "600002503",
"defn": "fhd",
"name": "江西卫视",
"tvgId": "江西卫视",
"logo": "https://garysclub.sharewithyou.dpdns.org/logos/ysp-live-logos/jxws.png",
"group": "卫视"
},
"lnws": {
"cnlid": "2024171303",
"pid": "600002505",
"defn": "fhd",
"name": "辽宁卫视",
"tvgId": "辽宁卫视",
"logo": "https://garysclub.sharewithyou.dpdns.org/logos/ysp-live-logos/lnws.png",
"group": "卫视"
},
"ahws": {
"cnlid": "2024171403",
"pid": "600002532",
"defn": "fhd",
"name": "安徽卫视",
"tvgId": "安徽卫视",
"logo": "https://garysclub.sharewithyou.dpdns.org/logos/ysp-live-logos/ahws.png",
"group": "卫视"
},
"hbws2": {
"cnlid": "2024171503",
"pid": "600002493",
"defn": "fhd",
"name": "河北卫视",
"tvgId": "河北卫视",
"logo": "https://garysclub.sharewithyou.dpdns.org/logos/ysp-live-logos/hebws.png",
"group": "卫视"
},
"sdws": {
"cnlid": "2029787903",
"pid": "600002513",
"defn": "fhd",
"name": "山东卫视",
"tvgId": "山东卫视",
"logo": "https://garysclub.sharewithyou.dpdns.org/logos/ysp-live-logos/sdws.png",
"group": "卫视"
},
"tjws": {
"cnlid": "2019927003",
"pid": "600152137",
"defn": "fhd",
"name": "天津卫视",
"tvgId": "天津卫视",
"logo": "https://garysclub.sharewithyou.dpdns.org/logos/ysp-live-logos/tjws.png",
"group": "卫视"
},
"jlws": {
"cnlid": "2025561503",
"pid": "600190405",
"defn": "fhd",
"name": "吉林卫视",
"tvgId": "吉林卫视",
"logo": "https://garysclub.sharewithyou.dpdns.org/logos/ysp-live-logos/jlws.png",
"group": "卫视"
},
"shanxiws": {
"cnlid": "2029795103",
"pid": "600190400",
"defn": "fhd",
"name": "陕西卫视",
"tvgId": "陕西卫视",
"logo": "https://garysclub.sharewithyou.dpdns.org/logos/ysp-live-logos/saxws.png",
"group": "卫视"
},
"nxws": {
"cnlid": "2025608503",
"pid": "600190737",
"defn": "fhd",
"name": "宁夏卫视",
"tvgId": "宁夏卫视",
"logo": "https://garysclub.sharewithyou.dpdns.org/logos/ysp-live-logos/nxws.png",
"group": "卫视"
},
"nmgws": {
"cnlid": "2025561203",
"pid": "600190401",
"defn": "fhd",
"name": "内蒙古卫视",
"tvgId": "内蒙古卫视",
"logo": "https://garysclub.sharewithyou.dpdns.org/logos/ysp-live-logos/nmgws.png",
"group": "卫视"
},
"ynws": {
"cnlid": "2025561303",
"pid": "600190402",
"defn": "fhd",
"name": "云南卫视",
"tvgId": "云南卫视",
"logo": "https://garysclub.sharewithyou.dpdns.org/logos/ysp-live-logos/ynws.png",
"group": "卫视"
},
"shanxiws2": {
"cnlid": "2025560803",
"pid": "600190407",
"defn": "fhd",
"name": "山西卫视",
"tvgId": "山西卫视",
"logo": "https://garysclub.sharewithyou.dpdns.org/logos/ysp-live-logos/shanxiws.png",
"group": "卫视"
},
"qhws": {
"cnlid": "2025559103",
"pid": "600190406",
"defn": "fhd",
"name": "青海卫视",
"tvgId": "青海卫视",
"logo": "https://garysclub.sharewithyou.dpdns.org/logos/ysp-live-logos/qhws.png",
"group": "卫视"
},
"xzws": {
"cnlid": "2025558003",
"pid": "600190403",
"defn": "fhd",
"name": "西藏卫视",
"tvgId": "西藏卫视",
"logo": "https://garysclub.sharewithyou.dpdns.org/logos/ysp-live-logos/xizangws.png",
"group": "卫视"
},
"cetv1": {
"cnlid": "2022823801",
"pid": "600171827",
"defn": "fhd",
"name": "中国教育电视台1",
"tvgId": "CETV1",
"logo": "https://garysclub.sharewithyou.dpdns.org/logos/ysp-live-logos/cetv1.png",
"group": "卫视"
},
"gxpd": {
"cnlid": "2029360403",
"pid": "600213139",
"defn": "fhd",
"name": "国学频道",
"tvgId": "国学",
"logo": "https://garysclub.sharewithyou.dpdns.org/logos/ysp-live-logos/guoxue.png",
"group": "卫视"
},
"xjws": {
"cnlid": "2019927403",
"pid": "600152138",
"defn": "fhd",
"name": "新疆卫视",
"tvgId": "新疆卫视",
"logo": "https://garysclub.sharewithyou.dpdns.org/logos/ysp-live-logos/xjws.png",
"group": "卫视"
}
};
const CATCHUP = ["cctv1", "cctv2", "cctv3", "cctv4", "cctv5", "cctv5p", "cctv6", "cctv7", "cctv8", "cctv9", "cctv10", "cctv14", "cctv15", "cctv16", "cctv164k", "cctv17", "cctv4k", "cctv8k", "cctvfyjc", "cctvdyjc", "cctvhjjc", "bjws", "jsws", "dfws", "zjws", "hnws", "hbws", "gdws", "gxws", "hljws", "hnws2", "cqws", "szws", "scws", "henanws", "fjdnhz", "gzhws", "jxws", "lnws", "ahws", "hbws2", "sdws", "tjws", "jlws", "shanxiws", "nxws", "nmgws", "ynws", "shanxiws2", "qhws", "xzws", "cetv1", "gxpd"];


// 央视频 7 天回看网关 · Cloudflare Worker 版
// 路由：
//   GET /                     或 /list.m3u8                        → 53 频道 M3U（自带 7 天 catchup 模板）
//   GET /<频道id>.m3u8                                             → 直播（302 跳央视频实时流）
//   GET /<频道id>.m3u8?playseek=20261225190000-20261225200000      → 回看（时移流）
// 兼容旧写法：/?ch=<频道id> 与 /?ch=list 亦可。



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

const __worker_default = {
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

export default __worker_default;
