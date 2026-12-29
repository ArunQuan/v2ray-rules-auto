# v2ray-rules-auto

自托管的 **v2rayN / v2rayNG / Xray / sing-box** 全自动国内外分流规则仓库，**全仓统一为唯一一条主力分流规则（`Auto-v4.4-智能分流（国内外精准去广告·极速）`）**，告别多版本选择困难，每日自动同步权威上游并经真实双核深度回归校验后发布。

## 唯一规则核心特性（Auto-v4.4 极简统一版）

- **全仓仅 1 条统一分流规则（`v2rayN/whitelist.json`）**：一键导入即用，无需在多套预设间来回切换。
- **国内外 640 条精准纯广告拦截（零下单/支付/图片误杀、零 Windows 11s 转圈）**：
  - 采用 **AWAvenue 秋风 `Only.Ads` + 精选纯海外广告网络**，经电商/支付/验证码/图片 CDN/页面分析硬白名单过滤，并配本地验证缓存与防缩水门禁（`< 500` 条或缩水 `> 20%` 自动中止）；
  - 全部广告与 QUIC 阻断规则均带 `ruleType: 1`（`ERuleType.Routing`），仅在路由层秒拒，TUN DNS `NXDOMAIN` 规则数为 `0`。
- **全协议防泄露（TCP / UDP 443 / 非 443 UDP + DNS 零交叉）**：
  - **苹果全系服务器（含 `apple.com.cn` / `icloud.com.cn` / App Store 下载 / iCloud / 系统更新 / Apple ID / TV+）与 TikTok 国际核心域全代理**；
  - 全部海外规则前置路由层 `UDP/443` 阻断，**TCP 与非 443 UDP（游戏/语音/Telegram 等）均直走代理**，即使遭遇污染 IP 也绝不掉进 `geoip:cn` 泄露直连；
  - 国内大流量下载（`steamcontent.com`、`update.microsoft.com`、`officecdnmac.microsoft.com`、`googleapis.cn`、`gstatic.cn`、`ibytedtos.com`、BT）直连并完整保留国内 HTTP/3 QUIC 加速；
  - Xray 默认开启 `ServeStale`（乐观缓存）并**关闭 `ParallelQuery`**，彻底消除 Xray 正常场景下国内外 DNS 交叉发包泄露（`googleapis.cn`/`gstatic.cn` 同样精准走国内 DNS），默认保留 IPv6，TUN 栈保持稳定 `gvisor`。

---

## 方式一：Windows 一键自动配置脚本（推荐，10 秒搞定）

在 Windows 上打开 **PowerShell**，运行下面这一行（纯系统自带 PowerShell 运行，自动备份原配置、绝不改动节点与订阅、自动写入全部三个地址 + 168 小时自动更新 + `IPIfNonMatch` + 防交叉 DNS + 稳定 `gvisor` 栈 + 原子校验下载双 `.dat`）：

```powershell
# 默认一键运行（写入配置 + 原子校验下载最新 Geo 文件）
irm https://raw.githubusercontent.com/ArunQuan/v2ray-rules-auto/main/scripts/setup-v2rayN.ps1 | iex

# 带参数运行示例（传参不可直接接在 | iex 后面）：
# 1. 仅只读预览不改文件：
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/ArunQuan/v2ray-rules-auto/main/scripts/setup-v2rayN.ps1))) -DryRun
# 2. 跳过重复下载大文件（3 秒只更新参数）：
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/ArunQuan/v2ray-rules-auto/main/scripts/setup-v2rayN.ps1))) -SkipGeoDownload
# 3. 纯 IPv4 宽带可选关闭 IPv6 查询，或海外抢单开启海外 FakeIP：
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/ArunQuan/v2ray-rules-auto/main/scripts/setup-v2rayN.ps1))) -BlockIPv6
```

> **跑完脚本后最后只需在 `v2rayN` 里点 1 下**：重新打开 `v2rayN` → **「设置 → 路由设置 → 左上角一键导入规则集」** → 启用唯一的 **`Auto-v4.4-智能分流（国内外精准去广告·极速）`**（旧版可删掉）→ 确定即可！  
> **更新提示**：v2rayN 定时更新「Geo 文件」只会更新 `.dat`/`.srs` 数据库，不会覆盖已导入的内嵌路由规则；每当版本号升级（如升到 `Auto-v4.4`）或修改了 `custom-*.txt` 时，请重新点一次「一键导入规则集」。

---

## 方式二：电脑端 v2rayN 手动配置

1. **「设置 → 参数设置 → v2rayN 设置」** 填入三个地址并将自动更新间隔设为 `168` 小时：
   - **Geo 文件来源**：`https://github.com/ArunQuan/v2ray-rules-auto/releases/latest/download/{0}.dat`
   - **sing-box ruleset 文件来源（GitHub Pages 静态 CDN）**：`https://arunquan.github.io/v2ray-rules-auto/sing-box/rule-set-{0}/{1}.srs`
   - **路由规则集来源**：`https://raw.githubusercontent.com/ArunQuan/v2ray-rules-auto/main/v2rayN/template.json`
2. **「帮助 → 检查更新」**：勾选 `GeoFiles` 与「通过代理更新」，点击更新。
3. **「设置 → 路由设置」**：点「一键导入规则集」，启用唯一的 **`Auto-v4.4-智能分流（国内外精准去广告·极速）`**，域名解析策略设为 `IPIfNonMatch`。
4. **「设置 → DNS 设置」**（简易 DNS）：直连 `223.5.5.5,119.29.29.29`、远程 `tcp://1.1.1.1,tcp://8.8.8.8`、Bootstrap `223.5.5.5`、直连期望 IP `geoip:cn`；开启 **乐观缓存（ServeStale）**、**关闭并行查询（ParallelQuery，防 Xray DNS 交叉泄露）**、保留 IPv6（按需决定 AAAA），TUN 栈保持 `gvisor`。

## 安卓端 v2rayNG 用法

在 v2rayNG **设置 → 资产文件管理** 中将两个下载地址改为：
- `geoip.dat`：`https://github.com/ArunQuan/v2ray-rules-auto/releases/latest/download/geoip.dat`
- `geosite.dat`：`https://github.com/ArunQuan/v2ray-rules-auto/releases/latest/download/geosite.dat`

## 自定义增删域名

编辑根目录 `custom-direct.txt`、`custom-proxy.txt`、`custom-block.txt` 并提交，Actions 会自动重新编译并经真实 Xray + sing-box 双核验证后发布。
