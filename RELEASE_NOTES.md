# v2rayN For FNOS v1.0.7

![项目头图](https://raw.githubusercontent.com/CyberShadowX/v2rayN-For-FNOS/v1.0.7/docs/assets/hero.svg)

原版 v2rayN 图形客户端、NAS/Docker 网络接管和上游更新，在飞牛中通过浏览器使用。

## 本次更新

- 安装向导「访问密码」可以留空：留空即免密码，在局域网或 Tailscale 内直接打开；也可以设置 4–128 个字符的自己的密码。
- 新增飞牛「应用设置」：随时修改密码或清空改为免密码，不需要旧密码，立即生效。
- 网页「访问与安全」同时支持设置、修改和改为免密码。
- 有密码时登录一次保持 30 天，手机和电脑都不用反复登录。
- 免密码只接受局域网和 Tailscale 设备直接访问，公网始终被拒绝；经 NAS 本机、容器、反向代理或隧道转发的访问和跨站请求也不接受，需要这些方式时请先设置密码。
- 从旧版本升级保留原有密码、证书、节点和配置。

## 下载与平台

| 项目 | 说明 |
| --- | --- |
| FPK | `fnv2rayn-1.0.7-x86.fpk` |
| 本轮实测平台 | fnOS 1.2.1202 / Debian 12 / x86_64 |
| 最低 fnOS 声明 | manifest：1.2.1010 |
| 随包 v2rayN | 7.25.6 |
| 独立网络组件 | Mihomo 1.19.34 |
| 网页入口 | HTTPS 18111 |

从[本次 Release](https://github.com/CyberShadowX/v2rayN-For-FNOS/releases/tag/v1.0.7)下载本应用 FPK，按同页 `SHA256SUMS.txt` 核对。

## 升级与访问方式

这是飞牛封装更新，在飞牛应用中心安装新 FPK；右侧“一键更新”只管理上游程序，不会升级网页封装。升级保留既有密码和数据。想改为免密码或换成自己的密码，在飞牛「应用中心 → 本应用 → 应用设置」中填写或留空即可。详见[访问指南](https://github.com/CyberShadowX/v2rayN-For-FNOS/blob/main/docs/ACCESS.md)。

## 本轮已完成验证

- Windows 源码 270 项：245 通过、25 项平台检查跳过；NAS 上 root 270 项全部通过；普通用户 266 项通过、4 项按权限跳过。
- Chrome 离线交互 16/16，包含免密码进入、设置密码、改为免密码和会话续期用例。
- 独立审查发现免密码会接受本机或容器转发来源的问题，已修复并补充测试后重新打包。
- fnOS 1.2.1202 上经应用中心完成 1.0.6 → 1.0.7 原位升级；升级后原访问凭据、TLS 与节点库字节保持，调用「应用设置」钩子改为免密码后，另一台电脑经 Tailscale 可直接进入，NAS 本机来源与跨站请求被拒绝，节点、证书与网络接管状态保持。
- 升级前对两个应用做了完整备份并记录摘要。

发布流程要求目标提交通过 Windows／Ubuntu 单元测试与浏览器 CI，当前状态见[源码检查工作流](https://github.com/CyberShadowX/v2rayN-For-FNOS/actions/workflows/checks.yml)。其余专项边界见[验证说明](https://github.com/CyberShadowX/v2rayN-For-FNOS/blob/main/docs/VALIDATION.md)。

## 同页附件

| 文件 | 用途 |
| --- | --- |
| `fnv2rayn-1.0.7-x86.fpk` | Linux x86_64 飞牛安装包 |
| `SHA256SUMS.txt` | 安装包、源码及说明附件 SHA-256 |
| `build-inventory.json` | 最终 FPK 文件摘要与结构检查 |
| `SOURCES.json` | 固定上游来源和源码归档摘要 |
| `v2rayN-For-FNOS-1.0.7-corresponding-source.tar.gz` | 封装源码、构建资料和固定上游源码归档 |
| `RELEASE_NOTES_zh-CN.md` | 发布说明离线副本 |

本项目为社区封装，第三方组件保留原始许可。GPLv3、对应源码及构建入口见[来源说明](https://github.com/CyberShadowX/v2rayN-For-FNOS/blob/main/docs/THIRD_PARTY.md)。
