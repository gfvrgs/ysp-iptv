# ysp-iptv —— 央视频 7 天回看网关（Cloudflare Worker 版）

把 `ysp-gateway`（PHP 版）整套协议原样搬到了 Cloudflare Worker：**不用服务器、不用装 PHP、不用跑任何东西**，push 到 GitHub 后由 Cloudflare 云端跑，你最后只需要拿到一个网址，填进 ArcaneTV 就行。

## 它能干什么

| 你访问的地址 | 是什么 |
| --- | --- |
| `https://你的域名/` 或 `/list.m3u8` | 53 个可回看频道的 M3U 列表（央视 21 + 卫视 30 + CETV-1 / 国学），每行带 `catchup="append" catchup-days="7" catchup-source="?playseek=…"` |
| `https://你的域名/cctv1.m3u8` | 直播：302 跳到央视频实时流（1080P） |
| `https://你的域名/cctv1.m3u8?playseek=20261226120000-20261226130000` | 回看：北京时间的起止时间，7 天内任意时间点，1080P 时移流 |

- 回看窗口：**7 天**（央视频上游限制，超出返回 416）。
- 时移规则：同一个「频道 + playseek 起点」首次请求记 t0，之后 2 分钟内每次请求按真实流逝时间往前推进播放点（模拟录像机）；停手 2 分钟后再点回看，从头开始。
- 测试流的分片是 h264 **1920×1080 25fps** + aac 的 TS，同一条央视频回看 CDN（`tlivecloud-playback-cdn.ysp.cctv.cn`）。
- 兼容旧参数：`/?ch=list`、`/?ch=cctv1` 也能用。

## 目录

```
ysp-worker/
├─ src/
│  ├─ proto.js        # 央视频 bkliveinfo 签名协议（TEA / 自定义Base64 / ck_guard_time / buildPacket）
│  ├─ channels.js     # 73 频道表（cnlid / livepid / 台标 / 分组）+ 53 个可回看 id
│  └─ index.js        # Worker 入口：列表 / 直播302 / 回看时移 / 重试 / 分片地址补全
├─ wrangler.toml      # Worker 配置（零绑定，无需 KV/环境变量）
├─ package.json
└─ .github/workflows/deploy.yml   # 可选：GitHub Actions 自动部署
```

---

## 部署（三选一，推荐方式一）

前提：有一个 GitHub 账号 + 一个 Cloudflare 账号（都免费，Cloudflare 注册后自带 `xxx.workers.dev` 子域）。

### 方式一：Cloudflare 控制台连 GitHub（最简单，不用 token）

1. 在 GitHub 新建一个仓库（public / private 都行），比如 `ysp-iptv`。
2. 把 **`ysp-worker` 文件夹里面的全部内容**（`src/`、`wrangler.toml`、`package.json`、`.github/`）上传到仓库**根目录**（不是再套一层 ysp-worker）。
   - 网页上传：仓库页 → Add file → Upload files → 把 `src` 文件夹和 `wrangler.toml`、`package.json` 拖进去 → Commit。
3. 打开 Cloudflare 控制台 → 左侧 **Workers & Pages** → **Create** → **Workers** → **Import from Git / Connect to Git** → 授权并选 `ysp-iptv` 仓库。
4. 构建设置：
   - Framework preset：`None`
   - Build command：留空（或 `npm install`）
   - Deploy command：`npx wrangler deploy`
5. 点 **Save and Deploy**，约 1 分钟后部署完成。控制台会显示访问地址，形如：
   `https://ysp-iptv.你的CF子域.workers.dev`
6. 浏览器打开这个地址：能看到一行行 `#EXTM3U … #EXTINF … https://…/cctv1.m3u8` 就成功了。以后改代码只要 `git push`，Cloudflare 自动重新部署。

### 方式二：GitHub Actions 自动部署（用到 Cloudflare API Token）

1. 同上把文件传到仓库根目录。
2. Cloudflare 控制台 → 右上头像 → **My Profile → API Tokens → Create Token** → 模板选 **Edit Cloudflare Workers** → 创建并复制 token。
   在控制台首页（或 Workers & Pages 概览）找到 **Account ID**。
3. GitHub 仓库 → **Settings → Secrets and variables → Actions → New repository secret**，加两条：
   - `CLOUDFLARE_API_TOKEN` = 刚才的 token
   - `CLOUDFLARE_ACCOUNT_ID` = Account ID
4. 仓库 → **Actions** → 选 `Deploy Worker` → **Run workflow**。跑完即部署好。

### 方式三：本机命令行（需要 Node 18+）

```bash
npm install -g wrangler
wrangler login
cd ysp-worker
wrangler deploy
```

---

## 填进 ArcaneTV

- **M3U 地址**：直接填 `https://ysp-iptv.你的CF子域.workers.dev/`（也可以浏览器打开它，另存为 `.m3u` 文件导入，频道条目和台标分组都在）。
- 列表里 53 个频道已经带好了 `catchup` 字段，点回看/时移会自动拼 `?playseek=起-止`。
- 只想试单频道：`https://…workers.dev/cctv1.m3u8`（直播）、`https://…workers.dev/jlws.m3u8?playseek=20261226120000-20261226130000`（吉林卫视回看）。
- 可用频道 id（53 个）：
  `cctv1 cctv2 cctv3 cctv4 cctv5 cctv5p cctv6 cctv7 cctv8 cctv9 cctv10 cctv14 cctv15 cctv16 cctv164k cctv17 cctv4k cctv8k cctvfyjc cctvdyjc cctvhjjc bjws jsws dfws zjws hnws hbws gdws gxws hljws hnws2 cqws szws scws henanws fjdnhz gzhws jxws lnws ahws hbws2 sdws tjws jlws shanxiws nxws nmgws ynws shanxiws2 qhws xzws cetv1 gxpd`
  （`cctv4k/cctv8k/cctv164k` 走 fhd；其余见 `src/channels.js`。）

---

## 本地先验一下（可选，不用部署也能测）

环境：Node 18+（本机 Node 22 已实测通过）。

```bash
cd ysp-worker
node --input-type=module -e "
import w from './src/index.js';
const r = await w.fetch(new Request('https://x.workers.dev/jlws.m3u8?playseek=20261226120000-20261226130000'));
console.log(r.status); console.log((await r.text()).split('\n').slice(0,10).join('\n'));
"
```

部署后自查：

```bash
curl -i https://你的域名/health                    # {"ok":true,"channels":53}
curl -s https://你的域名/ | head -5                 # #EXTM3U + 前两条 #EXTINF
curl -i "https://你的域名/cctv1.m3u8"                # 302 Location: http(s)://hlslive-...
curl -s "https://你的域名/jlws.m3u8?playseek=$(date -d '1 hour ago' +%Y%m%d%H)-$(date +%Y%m%d%H)" | head -8
```

---

## 常见问题（都实测过）

| 现象 | 原因 / 怎么办 |
| --- | --- |
| 打开列表正常，点直播/回看返回 `502` 或正文有 `iretcode=…` | Cloudflare 的出口 IP 被央视频风控的概率（部署后才能确认）。把返回的 `iretcode/errinfo` 发我，我换 Deno Deploy / Vercel 版（同一份 `src/proto.js` 直接用）。 |
| 浏览器打不开 `*.workers.dev`（超时） | 国内部分网络对 `workers.dev` 不稳。给 Worker 绑一个自己的域名：Worker → Settings → Domains & Routes → Add → Custom domain（域名要托管在 Cloudflare）；或换网络重试。 |
| 回看返回 `503 … 上游回看列表 HTTP 503` | 央视频回看 CDN 偶发 `upstream connect error`（本地实测约一半请求抽风）。Worker 已内置 5 轮重试（每轮重新签名 + http/https 交替，退避递增），一般第一次就过；若仍 503，播放器里重点一次即可。 |
| 回看返回 `503 央视频回看接口: iretcode=12 应版权方要求…` | 上游版权限制，**按时段生效**：实测 12-26 当天 CCTV-1 在约 11:20–11:40 时段被拒，但 30 分钟前和 6 小时前都正常；CCTV-2/3/5+/吉林卫视/4K 同时段正常。这是央视频自己的策略，换个时间点或换频道即可。 |
| 回看返回 `416` | 起点超出 7 天窗口。 |
| 回看返回 `400` | `playseek` 格式应为 `yyyyMMddHHmmss-yyyyMMddHHmmss`（北京时间 14 位）。 |
| 回看播着播着卡一下/首片偶发下不动 | 回看分片直连 `tlivecloud-playback-cdn.ysp.cctv.cn`，该 CDN 偶发断流，重连即可；分片确实存在且为 1920×1080 25fps h264。 |
| 时移不是“实时往前走”？ | 设计如此：同一 `playseek` 起点每次请求按 t0 起流逝时间推进（看起来就是录像带在播）；停 2 分钟从头再来。 |

> 本 Worker 只做协议签名与 302/清单转发，不存储、不分发任何视频内容；回看/直播流全部直连央视频官方 CDN（`hlslive-*.ysp.cctv.cn` / `tlivecloud-playback-cdn.ysp.cctv.cn`）。仅限自用学习。
