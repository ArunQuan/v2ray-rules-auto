# v2ray-rules-auto

自托管的 **v2rayN / Xray / sing-box** 全自动严格分流规则仓库，遵循 **Policy v1.4**，**全仓仅保留唯一主力配置（`Auto-v5.4-智能分流（严格海外优先·双端同源·Steam国内下载例外·精准去广告）`）**，并作为双端唯一的规范域名编译源，向 [shadowrocket-rules-auto](https://github.com/ArunQuan/shadowrocket-rules-auto)（`v5.4 Unified`）输出完全一致的 `CN-STRICT`、`OVERSEAS-STRICT`、`PRIVATE` 与 `scripts/policy.json`。

## Policy v1.4 核心原则（Auto-v5.4）

- **严格优先级（`domainStrategy = AsIs`）**：
  1. **精确自定义例外**：`custom-direct.txt` / `custom-proxy.txt` / `custom-block.txt`（同目标冲突立即中止；`custom-proxy.txt` 严格限定为可验证的 `full:<fqdn>` 或 `domain:<fqdn>`，禁止 `keyword:`/`regexp:`/`geosite:` 绕过 DNS 保护，且落在大国内父域下会触发 `CUSTOM_PROXY_DNS_CONFLICT` 拒绝构建）；
  2. **本地设备与协议例外**：仅明确内网域名（`geosite:private`）及 BitTorrent 协议直连（公网域名返回私有 IP 绝不据此改直连）；
  3. **国内外精准纯广告拦截**：排在所有品牌与业务之前，精准纯广告（含已核实的 6 个 Apple iAd 广告域，白名单保护 `api-adservices.apple.com`、电商/支付/深链/京东活动页 `sh.jd.com`/`wn.x.jd.com`/智能电视服务/蓝奏云/乐播投屏/Spotify 音频预加载等正常功能接口），全部 `ruleType: 1` 路由层秒拒、`0 NXDOMAIN`；
  4. **唯一的海外下载直连例外（Steam 中国大陆游戏内容下载节点）**：仅精确放行 12 个经核实的中国大陆 SteamPipe / 游戏内容下载主机名（如 `alibaba.cdn.steampipe.steamcontent.com`、`steampipe.steamcontent.tnkjmec.com`、`dl.steam.clngaa.com`、`cdn-ali/qc/ws.content.steamchina.com` 等），**严禁整段放行 `steamcontent.com`、`steamstatic.com`、`steamusercontent.com`、`geosite:steam@cn`**；
  5. **四个固定海外站点 + Apple / Microsoft / Google 全系强制代理**：`cn.bing.com`、`download.microsoft.com`、`download.visualstudio.microsoft.com`、`dcn01.ps5.update.playstation.net`、Apple 全系（含 `captive.apple.com`、`time.apple.com`、中国区、iCloud、App Store）、Microsoft 全系（含 `bingj.com`，**取消全部微软国内 CDN / Office / Windows Update / NCSI / `oneclient.sfx.ms` 例外**）、Google 全系（含 `googleapis.cn`、`gstatic.cn`、`ggpht.cn`、`google.cn`）；
  6. **Steam 其余业务 + 其他明确海外业务代理（`geosite:overseas-strict`）**：包含 Steam 登录/CM/商店/社区/支付/云存档/海外下载/客户端更新（`client-update.queniuqe.com`、`*.8686c.com`）、`geolocation-!cn`、以及中资出海/跨国混合海外业务（`category-cn-expat` + `tencentcloudapi.com` 海外区域与国际 API、`ru.ccb.com` 等海外建行分支、`wetv.qq.com`、微博海外子域、`intl.miui.com`、`ap-southeast-1.volces.com`、`unionpayintl.com`、`ae-ad-1.myhuaweicloud.com`、`ap-singapore.tencentcos.com`、`ap-southeast-1.aliyuncs.com`、`global.market.xiaomi.com`、`c.mi.com`）；
  7. **已确认国内业务白名单直连（`geosite:cn-strict`）**：合并 `cn ∪ geolocation-cn`（完整覆盖 1,200+ 银行/政务/邮政等显式 `.cn` 及主流三甲医院与城商行，仍绝对不含裸 `.cn`），严格拆分全部跨国混合父域，并将已确认中国大陆云区域（含 `cn-*.log/fc/mns/ots/kms/nas/cr`/`personal.cr`/`sms.aliyuncs.com`、`vod2/cos*/gz.file.myqcloud.com`、`cdn/console/api.qcloud.com`、`cdn/rtc/vod/ark.volces.com`）、建行 31 省市分行、31 省移动（`*.chinamobile.com`）、携程国内静态/图片 CDN（`dimg01..20`/`ws-*`/`pages.tripcdn.com`）、腾讯国服游戏/QQ音乐/腾讯视频/微信读书/起点/应用宝及小米/澎湃/微博常用国内子域纳入直连，未知子域与海外子域一律海外 DNS + 代理；剔除全部海外域及其父域与噪声广告域，保留国内 HTTP/3 QUIC；
  8. **未知公网域名默认代理（含陌生 `.cn`）**：`regexp:\.[a-zA-Z]` 排在原生 IP 之前，无论解析出国内、海外还是私有 IP 均走海外 DNS + 代理；
  9. **原生 IP 独立判断**：仅不带域名的原生 IP 连接进入 `geoip:private` → 明确海外 IP → `geoip:cn` → 其余代理兜底。
- **全故障零回退严格 DNS 隔离（`v2rayN 7.25.6` 简易 DNS 原生达标）**：
  - 全部 `proxy` 与 `block` 规则均设 `ruleType: 1`，仅数学零重叠的 `geosite:private`、`CN_DNS_DOMAINS`、12 个 Steam 国内下载主机和 `geosite:cn-strict` 走 `DirectDNS`（`223.5.5.5,119.29.29.29`、`skipFallback: true`），海外与未知域名直达默认 `RemoteDNS`（`tcp://1.1.1.1,tcp://8.8.8.8`）；
  - 每次 CI 均用真实 **Xray `v26.12.22`** 与 **`sing-box v1.14.12`** 实测全量 `normal`/`SERVFAIL`/`refused`、**同进程无重启 `normal → SERVFAIL → timeout → recovery` 连续状态切换**，以及**开启真实 DNS 缓存（TTL=2s）后的命中 → 过期失效 → 超时 → 恢复**（全部覆盖 `A` + `AAAA`），硬性校验国内 DNS 收到受保护查询严格为 **`0`**；且自动更新判断同时监听 `policy.json` 变更。
  - **节点引导与系统说明**：`v2rayN 7.25.6` 简易 DNS 会自动通过 `DirectDNS` 解析域名型节点服务器本身（无需担心海外阻塞），`BootstrapDNS` 保持国内纯 IP `223.5.5.5`；若常连需要认证页的公共 Wi-Fi 或使用不支持 UDP 的纯 TCP 节点，可按需在 `custom-direct.txt` 放行 `full:captive.apple.com`、`full:time.apple.com`、`full:msftconnecttest.com`（CI 测试与 DNS 矩阵均已兼容自定义覆盖）；开启 TUN 后访问内网路由器/NAS 建议直接使用局域网 IP；浏览器独立 DoH 及系统层旁路请以实机抓包为准。

---

## Windows 一键配置与升级（推荐）

先趁 `v2rayN` 运行中打开 **PowerShell** 下载并执行（通过当前代理锁定单次 Release Tag，自动预下载并 SHA-256 校验双 `.dat` 与 `CN-STRICT`/`OVERSEAS-STRICT` 标签，**同时自动预安装 TUN 模式所需的全部 5 个 `.srs` 规则集到 `bin\srss\`** → 优雅关闭 `v2rayN` 并清理残留本地代理 → 同时写入 `ConstItem` 与 `RoutingBasicItem` 兼容 `v2rayN 7.25.6` 及后续新版本 → 原子替换全部文件，任一步失败完整回滚）：

```powershell
# 推荐：先下载再预览与执行（Windows PowerShell 5.1+）
Invoke-WebRequest -Uri "https://raw.githubusercontent.com/ArunQuan/v2ray-rules-auto/main/scripts/setup-v2rayN.ps1" -OutFile "$env:TEMP\setup-v2rayN.ps1" -UseBasicParsing
& "$env:TEMP\setup-v2rayN.ps1" -DryRun
& "$env:TEMP\setup-v2rayN.ps1"

# 可选参数：
& "$env:TEMP\setup-v2rayN.ps1" -BlockIPv6
& "$env:TEMP\setup-v2rayN.ps1" -UltraFastFakeIP   # 仅对 sing-box TUN 模式生效（Xray 因 ruleType=1 跳过 FakeIP）
& "$env:TEMP\setup-v2rayN.ps1" -SkipGeoDownload   # 仅在本地 geosite.dat 已含严格标签时生效
```

## 已有用户升级顺序（重要）

> **一键脚本现已同步预装双 `.dat` 与 5 个必需 `.srs` 文件。如果你是纯手动更新，务必先导入 `Auto-v5.4` 路由，再点「更新 Geo 文件」，最后启用路由（因为 `v2rayN` 只会为已导入路由中出现的 `geosite:` 标签下载对应 `.srs`）。**

1. 趁 `v2rayN` 运行中执行上面的一键脚本（已自动预下新版双 `.dat` + 5 个 `.srs` 并写好配置）；
2. 重开 `v2rayN` → **「设置 → 路由设置」** → 删除旧版路由 → 点左上角 **「一键导入规则集」** → 选中唯一的 **`Auto-v5.4`** → 确定生效；
3. （可选）再点 **「帮助 / 检查更新 → 更新 Geo 文件」** 验证自动更新通道正常。

## 手动配置地址参考

- **Geo 文件来源**：`https://github.com/ArunQuan/v2ray-rules-auto/releases/latest/download/{0}.dat`
- **sing-box `.srs` 来源（GitHub Pages）**：`https://arunquan.github.io/v2ray-rules-auto/sing-box/rule-set-{0}/{1}.srs`
- **路由规则集来源**：`https://raw.githubusercontent.com/ArunQuan/v2ray-rules-auto/main/v2rayN/template.json`

## 自定义规则

编辑 `custom-direct.txt`、`custom-proxy.txt`、`custom-block.txt` 提交即可（同一域名同时出现在冲突文件，或 `custom-proxy.txt` 写入大国内父域下会导致简易 DNS 泄露的子域时，构建均会自动中止报错）。
