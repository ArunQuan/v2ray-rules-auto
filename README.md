# v2ray-rules-auto

自托管的 **v2rayN / v2rayNG / Xray / sing-box** 全自动国内外分流规则仓库，**全仓仅保留唯一一条主力分流规则（`Auto-v4.5-智能分流（国内外精准去广告·极速）`）**，每日自动同步权威上游并经真实 Xray + `sing-box` 8 组合 TUN 校验后发布。

## 核心特性（Auto-v4.5 长期稳定版）

- **单一主力规则（`v2rayN/whitelist.json` + `v2rayN/template.json`）**：一键导入即用，无多版本切换困扰。
- **精准轻量去广告（零电商/支付/深链/商业 SDK 误杀）**：
  - 采用 **AWAvenue `Only.Ads` + 核心海外广告网络**，经电商下单、支付、验证码、图片 CDN、移动深链（`adjust.com`/`adjust.cn`）与官方商业/归因 API（`business-api.tiktok.com`、`ads-api.twitter.com`、`api-adservices.apple.com`）白名单过滤，并配独立本地缓存与 168 小时过期告警；
  - 若海外比价时习惯点击 Google 搜索顶部赞助商广告链接，可在 `custom-proxy.txt` 中自行添加 `domain:googleadservices.com` 放行。
  - 全部广告与 QUIC 阻断规则均带 `ruleType: 1`（`ERuleType.Routing`），路由层秒拒且 TUN DNS `NXDOMAIN` 规则数为 `0`。
- **国内外精准分流 & 全协议防泄露**：
  - **Apple 全系（含 `apple.com.cn`/`icloud.com.cn`/`appstore.com`/`cdn-apple-mapkit.com`）、TikTok 国际核心域与 CapCut、海外 AI（ChatGPT/Claude/Gemini/Grok 及国际版 `kimi.ai`/`qwen.ai`/`minimax.io`/`qoder.com`/`lovart.ai`）、GitHub、Xbox、Steam 社区/登录（`cm.steampowered.com`）全代理**；
  - 全部海外规则与 `custom-proxy.txt` 均前置 `UDP/443` 路由层阻断，**TCP 与非 443 UDP（游戏/语音/Telegram 等）均直走代理**，即使遭遇污染中国 IP 也绝不掉进 `geoip:cn` 泄露直连；
  - 国内网站、国内版 AI（`kimi.com`/`tongyi.aliyun.com`/`minimaxi.com`/`hailuoai.com`）、Steam 国内下载 CDN（`steamcontent.com`/`geosite:steam@cn`）、微软精确 Office CDN（`officecdn-microsoft-com.akamaized.net`/`res*.cdn.office.net`）、`googleapis.cn`/`gstatic.cn`/`ggpht.cn`、`ibytedtos.com` 与 BT 直连并完整保留国内 HTTP/3 QUIC。

## DNS 行为与已知限制（如实说明）

- **默认配置**：`DirectDNS = 223.5.5.5,119.29.29.29`、`RemoteDNS = tcp://1.1.1.1,tcp://8.8.8.8`、`DirectExpectedIPs = geoip:cn`、开启 `ServeStale`（乐观缓存）、**关闭 `ParallelQuery`**、保留 IPv6（纯 IPv4 可选 `-BlockIPv6`）、TUN 栈保持 `gvisor`。
- **正常状态**：在实测的 42 项核心国内外域名中，**100% 仅命中各自预期的一组 DNS**（海外/Apple 国区/TikTok/`google.cn` 仅走远程 DNS；国内含 `googleapis.cn`/`gstatic.cn`/`res-h3.public.cdn.office.net` 仅走国内 DNS），正常运行时无跨组交叉查询。
- **已知限制（异常故障边界）**：截至 `v2rayN 7.25.6` 正式版，简易 DNS 模式不会为 Xray 远程 DNS 服务器组生成 `finalQuery: true`。因此当**上游远程 DNS（`1.1.1.1` 与 `8.8.8.8`）单次同时返回 `SERVFAIL`、VPS 到 DNS 的 TCP 53 抖动或网络瞬断**时，与国内集合重叠的少量代理域名（如 `apple.com.cn`、`icloud.com.cn`、`apple.cn`、`google.cn`、`ttwebview.com`、`kimi.ai`、`qwen.ai`）在 Xray 简易 DNS 下会尝试向下回退到国内 DNS 组。为保持普通用户一键配置简洁稳定，本仓库暂不强切复杂的高级自定义 DNS JSON；自动化测试已纳入该故障场景监控，待 `v2rayN` 正式版原生支持 `finalQuery` 后即可无缝补齐。

---

## 方式一：Windows 一键自动配置脚本（推荐）

在 Windows 上打开 **PowerShell** 运行（自动备份 `guiNConfig.json`、绝不动节点与订阅、先锁定单次固定 Release Tag 下载校验双 `.dat` 后原子替换、失败自动回滚）：

```powershell
# 默认一键运行（写入配置 + 同版本原子校验下载最新双 .dat）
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

> **重要区分**：`v2rayN` 的「更新 GeoFiles」只会更新本地 `geoip.dat`、`geosite.dat` 和 `.srs` 数据库，**不会自动更新你之前已经导入的内嵌路由规则 JSON**。每当版本号升级（如从 `Auto-v4.3`/`v4.4` 升到 `Auto-v4.5`）或你修改了 `custom-*.txt` 时，请按下面 2 步操作：

1. 若从旧版升级参数（如关闭 `ParallelQuery`、清掉 `GlobalFakeIp`），先运行一次上面的 `-SkipGeoDownload` 命令；
2. 打开 `v2rayN` → **「设置 → 路由设置」** → 删除或取消勾选旧版本规则 → 点左上角 **「一键导入规则集」** → 启用唯一的 **`Auto-v4.5-智能分流（国内外精准去广告·极速）`** → 点确定。

## 手动配置地址参考

- **Geo 文件来源**：`https://github.com/ArunQuan/v2ray-rules-auto/releases/latest/download/{0}.dat`
- **sing-box `.srs` 来源（GitHub Pages）**：`https://arunquan.github.io/v2ray-rules-auto/sing-box/rule-set-{0}/{1}.srs`
- **路由规则集来源**：`https://raw.githubusercontent.com/ArunQuan/v2ray-rules-auto/main/v2rayN/template.json`

## 自定义规则

编辑根目录 `custom-direct.txt`、`custom-proxy.txt`、`custom-block.txt` 提交即可（`custom-proxy.txt` 会自动生成对应的前置 `UDP/443` 阻断规则）。
