# v2ray-rules-auto

自托管的 **v2rayN / v2rayNG / Xray / sing-box** 全自动国内外分流规则仓库，**全仓仅保留唯一一条主力分流规则（`Auto-v4.6-智能分流（国内外精准去广告·极速）`）**，每日自动同步权威上游并经固定版本真实 Xray + `sing-box` 8 组合 TUN 校验后发布（无实质规则变动时不产生无意义空提交）。

## 核心特性（Auto-v4.6 长期稳定版）

- **单一主力规则（`v2rayN/whitelist.json` + `v2rayN/template.json`）**：一键导入即用，无多版本切换困扰。
- **精准轻量去广告（零电商/支付/深链/核心功能误杀）**：
  - 采用 **AWAvenue `Only.Ads` + 核心海外广告网络（含 `doubleclick.cn`/`googleadsserving.cn`）**，白名单精确保护电商下单、支付、验证码、图片 CDN、移动深链整后缀（`adjust.com`/`adjust.cn` 及子域）、官方商业/归因 API（`business-api.tiktok.com`、`ads-api.twitter.com`、`api-adservices.apple.com`），以及蓝奏云静态资源、Spotify 音频预加载、腾讯视频播放调度、西瓜视频搜索、乐播投屏核心接口、小米安装器与 VMOS 服务等正常功能域名；
  - 若海外比价时习惯点击 Google 搜索顶部赞助商广告链接，可在 `custom-proxy.txt` 中自行添加 `domain:googleadservices.com` 放行；在 `custom-direct.txt` 添加任意国内父域（如 `domain:jd.com`）时，构建脚本会自动按后缀剔除其下属广告规则，不会触发冲突。
  - 全部域名型广告与 QUIC 阻断规则均带 `ruleType: 1`（`ERuleType.Routing`），路由层秒拒且 TUN DNS `NXDOMAIN` 规则数为 `0`。
- **国内外精准分流 & 全协议防泄露**：
  - **Apple 全系（含 `apple.com.cn`/`icloud.com.cn`/`appstore.com`/`cdn-apple-mapkit.com`）、TikTok 国际核心域（含 `byteglb.com`/`byteoversea.net`）与 CapCut、海外 AI 及国际版 AI（ChatGPT/Claude/Gemini/Grok、`kimi.ai`/`qwen.ai`/`minimax.io`/`qoder.com`/`lovart.ai`）、微软海外全系、GitHub、Steam 社区/登录（`cm.steampowered.com`），以及常见被封/纯海外业务（PikPak、Sci-Hub、HoYoverse 国际服、Alibaba Cloud 国际站等）统一代理**；
  - 全部海外规则与 `custom-proxy.txt` 均前置 `UDP/443` 路由层阻断，**TCP 与非 443 UDP（游戏/语音/Telegram 等）均直走代理**；
  - 末尾兜底 `UDP/443` 阻断规则携带全量 IP 段并排在 `geoip:private` 与 `geoip:cn` 之后，**`IPIfNonMatch` 下未收录的国内/内网域名 `UDP/443`（含国内新站 QUIC、Hysteria2/TUIC/DoQ 等）可正常按 IP 直连**，仅未收录海外 IP 阻断 QUIC。
  - 国内网站、国内版 AI（`kimi.com`/`tongyi.aliyun.com`/`minimaxi.com`/`hailuoai.com`）、Steam 国内下载 CDN（`steamcontent.com`/`geosite:steam@cn`）、微软精确 Office CDN（`officecdn-microsoft-com.akamaized.net`/`res*.cdn.office.net`）、`googleapis.cn`/`gstatic.cn`/`ggpht.cn`、`ibytedtos.com` 与 BT 直连并完整保留国内 HTTP/3 QUIC。

## DNS 行为与已知限制（如实说明）

- **默认配置**：`DirectDNS = 223.5.5.5,119.29.29.29`、`RemoteDNS = tcp://1.1.1.1,tcp://8.8.8.8`、`DirectExpectedIPs = geoip:cn`、开启 `ServeStale`（乐观缓存）、**关闭 `ParallelQuery`**、保留 IPv6（纯 IPv4 可选 `-BlockIPv6`）、TUN 栈保持 `gvisor`。
- **正常状态**：在实测的 42 项核心国内外域名中，**100% 仅命中各自预期的一组 DNS**，正常运行时无跨组交叉查询。
- **已知限制 1（远程 DNS 同时故障边界）**：截至 `v2rayN 7.25.6` 正式版，简易 DNS 模式不会为 Xray 远程 DNS 服务器组生成 `finalQuery: true`。因此仅当上游远程 DNS（`1.1.1.1` 与 `8.8.8.8`）单次同时返回 `SERVFAIL`/不可达时，少量与国内集合重叠的代理域名（如 `apple.com.cn`、`icloud.com.cn`、`apple.cn`、`google.cn`、`ttwebview.com`、`kimi.ai`、`qwen.ai`）会在 Xray 下回退到国内 DNS 组；同时 sing-box 串行 DNS 模式下每条规则仅绑定首选远程 DNS（`1.1.1.1`），`8.8.8.8` 不参与自动切换。自动化测试已纳入该故障场景监控。
- **已知限制 2（局域网/路由器域名解析）**：`v2rayN 7.25.6` 简易 DNS 中 `geosite:private` 与国内域名共用 `DirectDNS`（无独立本地 DNS 槽位）。为保证国内站极速解析不走运营商 DNS，开启 TUN 后访问路由器或内网 NAS 建议直接使用局域网 IP（`geoip:private` 已直连），或在 `v2rayN` 简易 DNS 的 `Hosts` 栏添加静态映射（例如 `miwifi.com 192.168.31.1`）。

---

## 方式一：Windows 一键自动配置脚本（推荐）

在 Windows 上打开 **PowerShell** 运行（自动备份 `guiNConfig.json`、绝不动节点与订阅；**先趁当前代理在线下载并 SHA-256 校验同版本双 `.dat` 到临时目录，再优雅关闭 `v2rayN` 写入配置并原子替换**，彻底避免先断代理导致下载失败）：

```powershell
# 默认一键运行（先代理下载校验双 .dat -> 优雅关闭 v2rayN -> 写配置并原子替换）
irm https://raw.githubusercontent.com/ArunQuan/v2ray-rules-auto/main/scripts/setup-v2rayN.ps1 | iex

# 带参数运行示例（不可直接接在 | iex 后面）：
# 1. 只读预览：
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/ArunQuan/v2ray-rules-auto/main/scripts/setup-v2rayN.ps1))) -DryRun
# 2. 跳过重复下载 .dat（仅更新参数）：
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/ArunQuan/v2ray-rules-auto/main/scripts/setup-v2rayN.ps1))) -SkipGeoDownload
# 3. 纯 IPv4 网络可选关闭 IPv6 查询：
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/ArunQuan/v2ray-rules-auto/main/scripts/setup-v2rayN.ps1))) -BlockIPv6
```

## 已有用户如何从旧版本正确升级

> **重要区分**：`v2rayN` 的「更新 GeoFiles」只会更新本地 `geoip.dat`、`geosite.dat` 和 `.srs` 数据库，**不会自动更新你之前已经导入的内嵌路由规则 JSON**。每当版本号升级（如升到 `Auto-v4.6`）或你修改了 `custom-*.txt` 时，请按下面 2 步操作：

1. 直接在 `v2rayN` 运行状态下跑一次上面的一键命令（会自动先下好同版本 `.dat` 再提示优雅关闭并写配置）；
2. 重新打开 `v2rayN` → **「设置 → 路由设置」** → 删除旧版本规则 → 点左上角 **「一键导入规则集」** → 启用唯一的 **`Auto-v4.6-智能分流（国内外精准去广告·极速）`** → 点确定。

## 手动配置地址参考

- **Geo 文件来源**：`https://github.com/ArunQuan/v2ray-rules-auto/releases/latest/download/{0}.dat`
- **sing-box `.srs` 来源（GitHub Pages）**：`https://arunquan.github.io/v2ray-rules-auto/sing-box/rule-set-{0}/{1}.srs`
- **路由规则集来源**：`https://raw.githubusercontent.com/ArunQuan/v2ray-rules-auto/main/v2rayN/template.json`

## 自定义规则

编辑根目录 `custom-direct.txt`、`custom-proxy.txt`、`custom-block.txt` 提交即可（`custom-proxy.txt` 会自动生成对应的前置 `UDP/443` 阻断规则；`custom-direct.txt` 会按父域后缀自动避让广告拦截）。
