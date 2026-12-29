# v2ray-rules-auto

自托管的 **v2rayN / v2rayNG / Xray / sing-box** 全自动国内外分流规则仓库，每日自动同步权威上游并经真实双核校验后发布。

## 分流逻辑（Auto-v4.3 极限低延迟 + 国内外精准纯广告 + 零缩水强校验）

- **国内外确定纯广告精准拦截（零下单/支付/图片/统计误杀、零 Windows 11s 转圈）**：
  - 彻底淘汰臃肿且误杀严重的 2.07 MB `geosite:category-ads-all`；改用 **AWAvenue 秋风 `Only.Ads`（仅纯广告）+ 精选纯海外广告投放网络**，经电商/支付/验证码/图片 CDN/页面分析硬白名单清洗（仅 ~650 条 / ~18 KB）；
  - 全部广告拦截规则标记 `ruleType: 1`（`ERuleType.Routing`），仅在路由层 **`0.2 ms` 瞬发 `TCP RST`** 秒拒，不在 TUN DNS 发 `NXDOMAIN`，彻底消灭 Windows 多网卡 11.2 秒网页转圈。
- **极限低延迟 DNS & TUN 调优**：
  - 国内直连用 `223.5.5.5,119.29.29.29` 并行裸 UDP（3~15 ms，省 DoH 握手）+ `DirectExpectedIPs=geoip:cn` 防污染回退；
  - 海外走代理加密隧道内裸 TCP 53（`tcp://1.1.1.1,tcp://8.8.8.8`），零套娃 TLS 握手、不依赖节点 UDP 转发；
  - 开启 `IPIfNonMatch`（已知国内外与纯广告零前置 resolve 等待，未知域名才按 `geoip:cn` 二次判断）+ `ServeStale`（乐观缓存 0.2 ms 瞬返）+ `ParallelQuery`（双 DNS 竞速）+ TUN 稳定 `gvisor` 栈（默认保留 IPv6，纯 IPv4 环境可加 `-BlockIPv6`）；海外抢单还可加 `-UltraFastFakeIP` 将海外首包 DNS 压到 `0.1 ms`。
- **大流量直连保护 & 零泄露选择性 QUIC**：
  - `BitTorrent` 与 `geosite:category-public-tracker`、`steamcontent.com`、`update.microsoft.com`、`officecdnmac.microsoft.com` 等国内大流量下载直连并完整保留国内 HTTP/3 QUIC；
  - 仅对海外流量（含前置的 Apple 全系、TikTok 国际核心域与 `google.cn`）在路由层阻断 UDP/443（带 `ruleType: 1`，零 DNS NXDOMAIN 且绝不掉进 `geosite:cn` 泄露直连 IP），强制稳定 TCP；**苹果全系服务器（含 `apple.com.cn` / `icloud.com.cn` / App Store 下载 / iCloud / 系统更新 / Apple ID / TV+）全部走代理**。

---

## 方式一：Windows 一键自动配置脚本（推荐，换新电脑 10 秒搞定）

在任何 Windows 电脑上打开 **PowerShell**，复制下面一行命令回车即可（纯系统自带 PowerShell 原生运行，自动备份原配置、绝不改动你的节点与订阅、自动写入全部三个地址 + 每周 168 小时自动更新 + `IPIfNonMatch` + 极速防泄露 DNS + TUN 稳定 `gvisor` 栈 + 下载校验最新 Geo 文件）：

```powershell
# 默认一键运行（写入配置 + 原子校验下载最新 Geo 文件）
irm https://raw.githubusercontent.com/ArunQuan/v2ray-rules-auto/main/scripts/setup-v2rayN.ps1 | iex

# 带参数运行示例（传参不能直接接在 | iex 后面，请使用下面格式）：
# 1. 仅只读预览不改文件：
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/ArunQuan/v2ray-rules-auto/main/scripts/setup-v2rayN.ps1))) -DryRun
# 2. 跳过重复下载大文件（3 秒更新配置）：
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/ArunQuan/v2ray-rules-auto/main/scripts/setup-v2rayN.ps1))) -SkipGeoDownload
# 3. 启用海外 FakeIP 抢单模式 / 或纯 IPv4 网络启用 -BlockIPv6：
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/ArunQuan/v2ray-rules-auto/main/scripts/setup-v2rayN.ps1))) -UltraFastFakeIP
```

> - 如果直连 GitHub 下载 Geo 文件慢，可用上面带参格式传入 `-Proxy "http://127.0.0.1:10808"`。
> - **脚本跑完后最后只需点 1 下**：重新打开 v2rayN → **设置 → 路由设置 → 左上角「一键导入规则集」** → 勾选 **`Auto-v4.3-智能分流（国内外精准去广告·极速）`** 或 **`Auto-v4.3-智能分流（无去广告·极限低延迟）`**（旧版可右键删除）→ 确定即可！

---

## 方式二：电脑端 v2rayN 手动配置保姆级教程（5 步搞定）

### 第 1 步：填三个规则地址

打开 v2rayN → 顶部点 **「设置」→「参数设置」→「v2rayN 设置」**，把下面三行分别复制进对应输入框：

- **Geo 文件来源（Xray 用 `.dat`）**：
  ```text
  https://github.com/ArunQuan/v2ray-rules-auto/releases/latest/download/{0}.dat
  ```
- **sing-box ruleset 文件来源（sing-box / TUN 用 `.srs`，托管于 GitHub Pages 独立静态 CDN，彻底绕开 `raw.githubusercontent.com` 并发 503 限流）**：
  ```text
  https://arunquan.github.io/v2ray-rules-auto/sing-box/rule-set-{0}/{1}.srs
  ```
  > 备用 jsDelivr CDN 地址：`https://cdn.jsdelivr.net/gh/ArunQuan/v2ray-rules-auto@release/sing-box/rule-set-{0}/{1}.srs`
- **路由规则集来源**：
  ```text
  https://raw.githubusercontent.com/ArunQuan/v2ray-rules-auto/main/v2rayN/template.json
  ```

顺手把同一页面的 **「自动更新 Geo 文件的间隔」** 改成 `168`（每周自动更新一次，避免后台频繁覆写），点右下角 **「确定」** 保存。

### 第 2 步：下载最新规则库

回到主界面 → 点顶部 **「帮助」→「检查更新」**：
1. 确认 **`GeoFiles`** 那一行开关打开（如果直连 GitHub 慢，把底部的 **「通过代理更新」** 勾上）。
2. 点右下角 **「检查并更新」**，等右侧提示下载成功后关闭窗口。

### 第 3 步：一键导入并启用「智能分流」

点顶部 **「设置」→「路由设置」**：
1. 点左上角 **「一键导入规则集」**，列表里会新增四套预设：
   - **`Auto-v4.3-智能分流（国内外精准去广告·极速）`**（推荐主力：国内外精准纯广告拦截、零电商/图片误杀、零 11s 转圈）
   - **`Auto-v4.3-智能分流（无去广告·极限低延迟）`**（完全不拦任何广告的纯净极速版）
   - **`全局代理`**（美区账号绑卡或需要全部流量走国外时临时切换）
   - **`仅代理被墙`**（备用黑名单模式）
2. **勾选 `Auto-v4.3-智能分流（国内外精准去广告·极速）`**（或追求完全无过滤的 **`Auto-v4.3-智能分流（无去广告·极限低延迟）`**，把以前旧的规则取消勾选）。
3. 窗口最上方第一行 **「域名解析策略」** 务必选 **`IPIfNonMatch`**（已知域名零前置 resolve 等待，仅未收录域名按“服务器在国内”二次判断；第二行 sing-box 策略保持空白默认即可），点 **「确定」**。

### 第 4 步：填一下极限低延迟防泄露 DNS

点顶部 **「设置」→「DNS 设置」**（保持默认的简易 DNS 模式）：
- **直连 DNS** 填：`223.5.5.5,119.29.29.29`（国内双路裸 UDP 竞速，3~15 ms，省 DoH 握手）
- **远程 DNS** 填：`tcp://1.1.1.1,tcp://8.8.8.8`（走代理加密隧道内裸 TCP 53，100% 防泄露且零套娃 TLS 握手）
- **Bootstrap DNS** 填：`223.5.5.5`
- **直连期望 IP（DirectExpectedIPs）** 填：`geoip:cn`（启用 v2rayN 内置防污染回退：若国内 DNS 异常返回非中国 IP，自动回退远程 DNS）
- **性能优化开关**（推荐勾选，消除跨国 IPv6 等待与 DNS 抖动）：
  - **禁止 AAAA 查询（`BlockAAAAQuery`）**：按需决定（常用 IPv6 保持关闭；纯 IPv4 宽带可开启砍半海外 DNS）
  - **乐观缓存（`ServeStale`）**：开启（缓存过期 0.2ms 瞬返并后台静默刷新）
  - **并行查询（`ParallelQuery`）**：开启（双 DNS 竞速）
- **「设置 → TUN 模式设置」** 中建议保持 **协议栈（Stack）为 `gvisor`**（Windows 11 频繁休眠唤醒下比 `mixed` 更稳、不易静默断流；平时仅浏览器上网/下单也可以直接用系统代理 10808 端口）。
- 点 **「确定」** 保存。

### 第 5 步：开始使用

回到主界面选好你的节点，打开底部的 **系统代理**（或 **TUN 模式**）即可使用，后续规则库会每天自动同步更新。

---

## 安卓端 v2rayNG 用法

在 v2rayNG **设置 → 资产文件管理** 中，将两个文件下载地址分别改为：
- `geoip.dat`：`https://github.com/ArunQuan/v2ray-rules-auto/releases/latest/download/geoip.dat`
- `geosite.dat`：`https://github.com/ArunQuan/v2ray-rules-auto/releases/latest/download/geosite.dat`

点击右上角更新资产文件后，路由模式选「绕过局域网及大陆地址」，域名策略选 `IPIfNonMatch` / `IPOnDemand`。

---

## 10 秒检查有没有配成功

连上节点后做两件事：
1. 打开 **淘宝 / 百度**：秒开，且在 v2rayN 日志里看到对应请求走 `direct`（直连）。
2. 打开 https://ipleak.net 或 https://browserleaks.com/dns ：
   - 顶部显示的是你的 **国外节点 IP**；
   - 下方 **DNS** 列表里 **没有出现国内宽带 / 阿里 / 腾讯 DNS**（只看到 Cloudflare / Google 等国外 DNS），即说明分流与防 DNS 泄露全部生效。

---

## 上游数据源与自动更新

- 核心规则库：`Loyalsoldier/v2ray-rules-dat`（每日同步 + SHA-256 校验）
- sing-box 转换：`runetfreedom/geodat2srs`（自动生成 `rule-set-geoip` 与 `rule-set-geosite`）
- 每日北京时间 **09:10** 通过 GitHub Actions 自动构建，并通过真实 `Xray-core` 和 `sing-box` 二进制检查后发布。

## 自定义增删域名

直接在 GitHub 网页编辑仓库根目录下的三个文件并提交，Actions 会自动重新生成 `v2rayN/*.json`：
- `custom-direct.txt`：强制直连域名
- `custom-proxy.txt`：强制代理域名
- `custom-block.txt`：强制拦截域名
