# v2ray-rules-auto

自托管的 **v2rayN / Xray / sing-box** 全自动严格分流规则仓库，遵循 **策略版本 1.0**，**全仓仅保留唯一主力配置（`Auto-v5.0-智能分流（严格海外优先·Steam国内下载例外·精准去广告）`）**，与 [shadowrocket-rules-auto](https://github.com/ArunQuan/shadowrocket-rules-auto) 共用字节级一致的 `scripts/policy.json` 和 `scripts/core_expectations.json`。

## 策略版本 1.0 核心原则（Auto-v5.0）

- **严格优先级（`domainStrategy = AsIs`）**：
  1. **精确自定义例外**：`custom-direct.txt` / `custom-proxy.txt` / `custom-block.txt`（同目标冲突立即中止构建）；
  2. **本地设备与协议例外**：仅明确内网域名（`geosite:private`）及 BitTorrent 协议直连（公网域名返回私有 IP 绝不据此改直连）；
  3. **国内外精准纯广告拦截**：排在所有品牌与业务之前，611 条精准纯广告（含已核实的 5 个 Apple iAd 广告域，放行 `api-adservices.apple.com` 及电商/支付/深链/蓝奏云/乐播投屏/Spotify 音频预加载等正常功能接口），全部 `ruleType: 1` 路由层秒拒、`0 NXDOMAIN`；
  4. **唯一的海外下载直连例外（Steam 中国大陆游戏内容下载节点）**：仅精确放行 12 个经核实的中国大陆 SteamPipe / 游戏内容下载主机名（如 `alibaba.cdn.steampipe.steamcontent.com`、`steampipe.steamcontent.tnkjmec.com`、`dl.steam.clngaa.com`、`cdn-ali/qc/ws.content.steamchina.com` 等），**严禁整段放行 `steamcontent.com`、`steamstatic.com`、`steamusercontent.com`、`geosite:steam@cn`**；
  5. **四个固定海外站点 + Apple / Microsoft / Google 全系强制代理**：`cn.bing.com`、`download.microsoft.com`、`download.visualstudio.microsoft.com`、`dcn01.ps5.update.playstation.net`、Apple 全系（含 `captive.apple.com`、`time.apple.com`、中国区、iCloud、App Store）、Microsoft 全系（**取消全部微软国内 CDN / Office / Windows Update / NCSI / `oneclient.sfx.ms` 例外**）、Google 全系（含 `googleapis.cn`、`gstatic.cn`、`ggpht.cn`、`google.cn`）；
  6. **Steam 其余业务 + 其他明确海外业务代理**：Steam 登录/CM/商店/社区/支付/云存档/海外下载/客户端更新（`client-update.queniuqe.com`、`*.8686c.com`）与 `geosite:overseas-strict` 全部代理；
  7. **已确认国内业务白名单直连（`geosite:cn-strict`）**：与所有海外/代理域及其父域数学零重叠、不含裸 `.cn`（`tld-cn`），保留国内 HTTP/3 QUIC；
  8. **未知公网域名默认代理（含陌生 `.cn`）**：`regexp:\.[a-zA-Z]` 排在原生 IP 之前，无论解析出国内、海外还是私有 IP 均走海外 DNS + 代理；
  9. **原生 IP 独立判断**：仅不带域名的原生 IP 连接进入 `geoip:private` → 明确海外 IP → `geoip:cn` → 其余代理兜底。
- **全故障零回退严格 DNS 隔离（`v2rayN 7.25.6` 简易 DNS 原生达标）**：
  - 全部 `proxy` 与 `block` 规则均设 `ruleType: 1`，仅数学零重叠的 `geosite:private`、`CN_DNS_DOMAINS`、12 个 Steam 国内下载主机和 `geosite:cn-strict` 走 `DirectDNS`（`223.5.5.5,119.29.29.29`、`skipFallback: true`），海外与未知域名直达默认 `RemoteDNS`（`tcp://1.1.1.1,tcp://8.8.8.8`）；
  - 每次 CI 均用真实 **Xray `v26.12.22`** 与 **`sing-box v1.14.12`** 实测正常、`SERVFAIL`、拒绝连接、超时无回应与恢复 5 种场景 × IPv4/IPv6 查询，硬性校验国内 DNS 收到受保护查询严格为 **`0`**。
  - **节点与系统说明**：建议节点服务器尽量使用固定 IP（保留原有 TLS SNI），减少节点域名引导查询；开启 TUN 后访问内网路由器/NAS 建议直接使用局域网 IP；浏览器独立 DoH 及系统层旁路请以实机抓包为准。

---

## Windows 一键配置与升级（推荐）

先趁 `v2rayN` 运行中打开 **PowerShell** 执行（自动先通过当前代理锁定单次 Release Tag 预下载并 SHA-256 校验双 `.dat` → 优雅关闭 `v2rayN` → 备份并写入策略 v1.0 配置 → 原子替换双 `.dat`，任一步失败连同 `guiNConfig.json` 与首装半成品一并完整回滚）：

```powershell
# 默认一键运行
irm https://raw.githubusercontent.com/ArunQuan/v2ray-rules-auto/main/scripts/setup-v2rayN.ps1 | iex

# 带参数示例（不可直接拼在 | iex 后）：
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/ArunQuan/v2ray-rules-auto/main/scripts/setup-v2rayN.ps1))) -DryRun
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/ArunQuan/v2ray-rules-auto/main/scripts/setup-v2rayN.ps1))) -SkipGeoDownload
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/ArunQuan/v2ray-rules-auto/main/scripts/setup-v2rayN.ps1))) -BlockIPv6
```

## 已有用户升级顺序（重要）

> **必须先更新 GeoFiles（获取含 `cn-strict` / `overseas-strict` 的新版 `geosite.dat` 与 `.srs`），再重新导入 `Auto-v5.0` 路由！**

1. 趁 `v2rayN` 运行中执行上面的一键脚本（已自动预下新版双 `.dat` 并写好配置）；
2. 重开 `v2rayN` → **「帮助 / 检查更新 → 更新 Geo 文件」**（拉取 GitHub Pages 最新的 `geosite-cn-strict.srs` 与 `geosite-overseas-strict.srs`）；
3. **「设置 → 路由设置」** → 删除旧版路由 → 点左上角 **「一键导入规则集」** → 启用唯一的 **`Auto-v5.0`** → 确定生效。

## 手动配置地址参考

- **Geo 文件来源**：`https://github.com/ArunQuan/v2ray-rules-auto/releases/latest/download/{0}.dat`
- **sing-box `.srs` 来源（GitHub Pages）**：`https://arunquan.github.io/v2ray-rules-auto/sing-box/rule-set-{0}/{1}.srs`
- **路由规则集来源**：`https://raw.githubusercontent.com/ArunQuan/v2ray-rules-auto/main/v2rayN/template.json`

## 自定义规则

编辑 `custom-direct.txt`、`custom-proxy.txt`、`custom-block.txt` 提交即可（同一域名同时出现在冲突文件时构建会自动中止报错；`custom-proxy.txt` 自动继承海外 DNS 与 UDP/443 保护）。
