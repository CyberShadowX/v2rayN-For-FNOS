# v2rayN For FNOS v1.0.8

![项目头图](https://raw.githubusercontent.com/CyberShadowX/v2rayN-For-FNOS/v1.0.8/docs/assets/hero.svg)

原版 v2rayN 图形客户端、NAS/Docker 网络接管和上游更新，在飞牛中通过浏览器使用。

## 本次更新

- 右侧新增 **单独更新 GeoFiles**。显示正在下载的文件与进度，失败项单独重试。整批校验后仅替换变化文件，完成后不自动重启。
- **一键更新** 先检查版本。已是最新时跳过下载和重启，仅独立网络组件有更新时保持桌面运行。右侧显示结果、失败阶段与最近操作时间，刷新后仍能查看。
- v2rayN 内核短暂重载时保留接管约 12 秒。长时间中断会退出接管，流量可能转为直连。满足条件时在 90 秒内最多尝试恢复一次，可手动取消。保留手动关闭和客户端互斥。

左侧仍使用原版 v2rayN。只想刷新默认规则时，请用右侧新入口。新规则在下次内核重载时生效。请勿两侧同时更新，自定义规则源仍由原版管理。

## 下载与平台

| 项目 | 说明 |
| --- | --- |
| FPK | `fnv2rayn-1.0.8-x86.fpk` |
| 本轮实测平台 | fnOS 1.2.1202 / Debian 12 / x86_64 |
| 最低 fnOS 声明 | manifest：1.2.1010 |
| 随包 v2rayN | 7.25.6 |
| 随包独立网络组件 | Mihomo 1.19.34 |
| 网页入口 | HTTPS 18111 |

从[本次 Release](https://github.com/CyberShadowX/v2rayN-For-FNOS/releases/tag/v1.0.8)下载本应用 FPK，按同页 `SHA256SUMS.txt` 核对。

FPK 的 SHA-256 为 `990d342cebf39590f51bb7efdc16ee8d50ded917278c5131c7a704b9052598b2`。

## 升级与验证

这是社区维护的未签名 FPK。备份现有配置、核对摘要后，通过飞牛应用中心原位升级。网页和接管功能由新版 FPK 提供，右侧“一键更新”管理上游组件。操作步骤见[更新与回滚](https://github.com/CyberShadowX/v2rayN-For-FNOS/blob/v1.0.8/docs/UPDATE.md)。

- fnOS 1.2.1202 上完成 1.0.7 → 1.0.8 原位升级，节点、配置、证书和访问方式保留。
- 右侧实测 GeoFiles 20/20，独立网络组件从 1.19.34 升级至 1.19.35，再次点击显示已是最新。原版重启服务后接管保持，NAS 与 Docker 联网检查通过。
- NAS 管理员测试 301/301，Chrome 离线交互 21/21。完整范围与限制见[验证说明](https://github.com/CyberShadowX/v2rayN-For-FNOS/blob/v1.0.8/docs/VALIDATION.md)，两平台 CI 见[源码检查](https://github.com/CyberShadowX/v2rayN-For-FNOS/actions/workflows/checks.yml)。

## 同页附件

| 文件 | 用途 |
| --- | --- |
| `fnv2rayn-1.0.8-x86.fpk` | Linux x86_64 飞牛安装包 |
| `SHA256SUMS.txt` | 安装包、源码及说明附件 SHA-256 |
| `build-inventory.json` | 最终 FPK 文件摘要与结构检查 |
| `SOURCES.json` | 固定上游来源和源码归档摘要 |
| `v2rayN-For-FNOS-1.0.8-corresponding-source.tar.gz` | 封装源码、构建资料和固定上游源码归档 |
| `RELEASE_NOTES_zh-CN.md` | 发布说明离线副本 |

本项目为社区封装，第三方组件保留原始许可。GPLv3、对应源码及构建入口见[来源说明](https://github.com/CyberShadowX/v2rayN-For-FNOS/blob/v1.0.8/docs/THIRD_PARTY.md)。
