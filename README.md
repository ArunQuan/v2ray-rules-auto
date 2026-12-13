# v2ray-rules-auto

自托管的 **v2rayN / v2rayNG / Xray / sing-box** 全自动国内外分流规则仓库，每日自动同步权威上游并经真实双核校验后发布。

## 分流逻辑

- **确定的国内网站**：`geosite:cn` / `.cn` / 国内公共 DNS / `geosite:apple-cn` → **直连（走国内）**
- **确定的国外网站**：`geosite:google` / `geosite:geolocation-!cn` → **代理（走国外）**
- **未知域名（名单里没有）**：经远程加密 DoH 解析 IP 后按 `geoip:cn` 二次判断
  - 服务器在国内 → **直连（走国内）**
  - 服务器在国外或不确定 → **兜底代理（走国外）**
- **苹果双账号友好**：`geosite:apple-cn`（App Store 下载 CDN、系统更新、国内 iCloud）走国内满速不费流量；纯海外苹果服务（Apple TV+ / Apple News / Apple Intelligence 等）自动落入海外代理。需要外区账号绑卡/全走代理时，临时切到「全局代理」预设即可。

## 上游数据源

- 核心规则库：`Loyalsoldier/v2ray-rules-dat`（每日同步 + SHA-256 校验）
- sing-box 转换：`runetfreedom/geodat2srs`（自动生成 `rule-set-geoip` 与 `rule-set-geosite`）
- 每日北京时间 **09:10** 自动构建，并通过真实 `Xray-core` 和 `sing-box` 二进制检查后发布。

---

## v2rayN 快速配置（3 分钟）

打开 **v2rayN → 设置 → 参数设置 → v2rayN 设置**，填入以下三个地址：

1. **Geo 文件来源（Xray 用 `.dat`）**：
   ```text
   https://github.com/ArunQuan/v2ray-rules-auto/releases/latest/download/{0}.dat
   ```
2. **sing-box ruleset 文件来源（sing-box / TUN 用 `.srs`）**：
   ```text
   https://raw.githubusercontent.com/ArunQuan/v2ray-rules-auto/release/sing-box/rule-set-{0}/{1}.srs
   ```
3. **路由规则集来源**：
   ```text
   https://raw.githubusercontent.com/ArunQuan/v2ray-rules-auto/main/v2rayN/template.json
   ```

### 启用步骤

1. 把 **「自动更新 Geo 文件的间隔」** 设为 `24`，点击确定。
2. 菜单栏点 **帮助 → 检查更新**，确认 `GeoFiles` 为 `On`（可勾「通过代理更新」），点 **检查并更新**。
3. 菜单栏点 **设置 → 路由设置 → 一键导入规则集**，勾选 **`智能分流（去广告）`**（如果个别国内 App 被广告规则误杀，切 **`智能分流（无去广告）`**）。
4. 顶部 **域名解析策略** 务必选 **`IPOnDemand`**（sing-box 域名解析策略留空默认即可）。
5. **防 DNS 泄露设置**：在「DNS 基础设置」里保持简易 DNS，直连 DNS 填 `223.5.5.5` / `119.29.29.29`，远程 DNS 填 `https://cloudflare-dns.com/dns-query`。

---

## 安卓 v2rayNG 用法

在 v2rayNG **设置 → 资产文件管理** 中，把 `geoip.dat` 和 `geosite.dat` 的下载地址分别改为：
- `https://github.com/ArunQuan/v2ray-rules-auto/releases/latest/download/geoip.dat`
- `https://github.com/ArunQuan/v2ray-rules-auto/releases/latest/download/geosite.dat`

路由模式选「绕过局域网及大陆地址」，域名策略选 `IPIfNonMatch` / `IPOnDemand`。

---

## 自定义增删域名

直接在 GitHub 网页编辑仓库根目录下的三个干净文件即可，保存提交后 Actions 会自动重新生成路由 JSON：
- `custom-direct.txt`：强制直连域名
- `custom-proxy.txt`：强制代理域名
- `custom-block.txt`：强制拦截域名
