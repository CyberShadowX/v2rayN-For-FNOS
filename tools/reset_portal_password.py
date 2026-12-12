"""Set this app's web access: a new password, or open access. Root only; no password arguments.

Used by an administrator in a NAS terminal and by fnOS "应用设置" (config_callback),
which passes the settings form through the ``wizard_portal_password`` environment value.
"""
import argparse
import getpass
import json
import os
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from runtime.credentials import PASSWORD_RULE, CredentialError, require_administrator, reset_password

WIZARD_PASSWORD = "wizard_portal_password"


class PrivateParser(argparse.ArgumentParser):
    def error(self, message):
        # argparse normally repeats unknown argument values. A caller who used
        # an unsupported --password option must not have that value echoed.
        self.exit(2, "参数无效，请使用 --help 查看用法；密码仅可交互输入或由标准输入提供。\n")


def report(message):
    """fnOS shows TRIM_TEMP_LOGFILE to the user after a settings hook fails."""
    target = os.environ.get("TRIM_TEMP_LOGFILE")
    if target:
        try:
            with open(target, "a", encoding="utf-8") as stream:
                stream.write(message + "\n")
        except OSError:
            pass
    print(message, file=sys.stderr)


def app_from_base(base):
    try:
        app = json.loads((Path(base) / "package.json").read_text(encoding="utf-8"))["app"]
    except (OSError, ValueError, KeyError, TypeError):
        raise CredentialError("无法识别本应用") from None
    if app not in ("v2rayn", "clash"):
        raise CredentialError("无法识别本应用")
    return app


def main():
    parser = PrivateParser(description="设置本应用的网页访问方式：新密码或免密码。不清理节点、订阅或 TLS。需要 NAS 管理员 root 权限。")
    parser.add_argument("--app", choices=("v2rayn", "clash"), help="应用；与 --base 二选一")
    parser.add_argument("--base", type=Path, help="应用安装目录（从其中的 package.json 识别应用）")
    parser.add_argument("--var", required=True, type=Path, help="fnOS 为本应用分配的 var 数据目录")
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--open", action="store_true", help="改为免密码访问（仅局域网与 Tailscale 可打开）")
    source.add_argument("--password-stdin", action="store_true", help="从标准输入读取新密码及确认各一行，不接受命令行密码")
    source.add_argument("--from-wizard", action="store_true", help="读取飞牛「应用设置」表单；留空即免密码")
    args = parser.parse_args()
    try:
        require_administrator()
        if bool(args.app) == bool(args.base):
            raise CredentialError("请指定 --app 或 --base 其中之一")
        app = args.app or app_from_base(args.base)
        if args.open:
            new_password = None
        elif args.from_wizard:
            new_password = os.environ.get(WIZARD_PASSWORD) or None
        elif args.password_stdin:
            first = sys.stdin.readline(2050)
            second = sys.stdin.readline(2050)
            if not first.endswith("\n") or not second.endswith("\n") or sys.stdin.read(1):
                raise CredentialError("标准输入须仅包含新密码与确认两行")
            new_password = first.removesuffix("\n").removesuffix("\r")
            if new_password != second.removesuffix("\n").removesuffix("\r"):
                raise CredentialError("两次输入的新密码不一致")
        else:
            new_password = getpass.getpass(f"新访问密码（{PASSWORD_RULE}，直接回车表示免密码）：") or None
            if new_password is not None and new_password != getpass.getpass("再次输入新密码："):
                raise CredentialError("两次输入的新密码不一致")
        reset_password(args.var, app, new_password)
    except CredentialError as error:
        report("访问设置未完成：" + str(error))
        return 1
    except (PermissionError, OSError, EOFError):
        report("访问设置未完成：请核对 root 权限、应用数据目录、密码要求与两次输入。")
        return 1
    if new_password is None:
        print("已改为免密码访问：局域网与 Tailscale 内直接打开，公网及经本机、容器、反向代理转发的访问仍被拒绝。节点与 TLS 保持不变。")
    else:
        print("访问密码已更新；旧网页登录会话将失效，请使用新密码重新登录。节点与 TLS 保持不变。")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
