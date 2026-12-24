# v2rayN For FNOS v1.0.10

![项目头图](https://raw.githubusercontent.com/CyberShadowX/v2rayN-For-FNOS/v1.0.10/docs/assets/hero.svg)

**日常只需点右侧「一键更新」。** 无需先检查，也不用再到左侧重复更新。使用自定义规则来源时请在原版客户端处理，两边不要同时更新。

## 本次更新

- 选好可用节点后，直接点右侧 **一键更新**。一次核对 v2rayN、Xray、客户端 Mihomo、sing-box 和 NAS 接管组件的官方稳定版，同时下载并校验默认 GeoFiles。展开「查看 6 项明细」可看各项版本和规则文件数。
- 仅替换有变化的内容。六项都没变化时不重启，只有接管组件变化时保留桌面。客户端、内核或规则需要生效时合并重载一次。此前已开启接管的会在条件允许时恢复，手动关闭和另一客户端持有接管时不会抢占。
- 规则下载失败会保留原文件。若程序已更新，右侧显示「部分完成」。想只刷新规则、暂时不重载，可点「单独更新 GeoFiles」。
- 合入 1.0.9 的本机粘贴、机场订阅导入、网络设置提示和按场景查看功能。添加订阅后，请到原版「订阅分组」确认并更新订阅。

<img src="https://raw.githubusercontent.com/CyberShadowX/v2rayN-For-FNOS/v1.0.10/docs/assets/update.webp" width="390" alt="一键更新六项明细示例" />

重载期间桌面和外网可能短暂中断，接管退出后流量可能转为直连。升级后请核对网络接管和实际联网情况。

## 下载与平台

| 项目 | 说明 |
| --- | --- |
| FPK | `fnv2rayn-1.0.10-x86.fpk` |
| 本轮实测平台 | fnOS 1.2.1202 / Debian 12 / x86_64 |
| 最低 fnOS 声明 | manifest：1.2.1010 |
| 随包 v2rayN | 7.25.6 |
| 随包独立网络组件 | Mihomo 1.19.34 |
| 网页入口 | HTTPS 18111 |

从[本次 Release](https://github.com/CyberShadowX/v2rayN-For-FNOS/releases/tag/v1.0.10)下载本应用 FPK，按同页 `SHA256SUMS.txt` 核对。

FPK 的 SHA-256 为 `1883897ceaffc547f6f1ccb7bfea96a5d2cbbe020b740e4c6e3cb03b38ce98af`。

## 升级与验证

这是社区维护的未签名 FPK。备份现有配置、核对摘要后，通过飞牛应用中心原位升级。网页和接管功能由新版 FPK 提供，右侧“一键更新”管理上游组件。操作步骤见[更新与回滚](https://github.com/CyberShadowX/v2rayN-For-FNOS/blob/v1.0.10/docs/UPDATE.md)。

- 实机从 1.0.9 原位升级至 1.0.10，节点、设置、证书和访问方式保持。没有单独实测从 1.0.8 直接升级或 ARM 设备。
- 在线第一次校验 GeoFiles 20/20，更新 1 个文件，合并重载一次后接管恢复。再次执行未发现变化，桌面和 Xray 未重启。NAS 与 Docker 联网正常。
- 另在隔离目录实测三项内核的官方下载、升级及文件回滚。NAS 管理员测试 335/335。详见[验证说明](https://github.com/CyberShadowX/v2rayN-For-FNOS/blob/v1.0.10/docs/VALIDATION.md)和[双平台源码检查](https://github.com/CyberShadowX/v2rayN-For-FNOS/actions/workflows/checks.yml)。

## 同页附件

| 文件 | 用途 |
| --- | --- |
| `fnv2rayn-1.0.10-x86.fpk` | Linux x86_64 飞牛安装包 |
| `SHA256SUMS.txt` | 安装包、源码及说明附件 SHA-256 |
| `build-inventory.json` | 最终 FPK 文件摘要与结构检查 |
| `SOURCES.json` | 固定上游来源和源码归档摘要 |
| `v2rayN-For-FNOS-1.0.10-corresponding-source.tar.gz` | 封装源码、构建资料和固定上游源码归档 |
| `RELEASE_NOTES_zh-CN.md` | 发布说明离线副本 |

本项目为社区封装，第三方组件保留原始许可。GPLv3、对应源码及构建入口见[来源说明](https://github.com/CyberShadowX/v2rayN-For-FNOS/blob/v1.0.10/docs/THIRD_PARTY.md)。
