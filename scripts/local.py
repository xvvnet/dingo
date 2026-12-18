"""Run the Mac app or native integration test against an isolated Dingo server."""

import argparse
import getpass
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[1]
SERVER = ROOT / "server/target/debug/dingo-server"
DEFAULT_APP = ROOT / "target/macos/Dingo.app"
EMAIL = "demo@dingo.test"


def run_local(directory, profile, test, client):
    server = [str(SERVER), "--data-dir", directory]

    def operator(*args, data=None):
        return subprocess.check_output(server + list(args), text=True, input=data).strip()

    operator("init")
    password = secrets.token_urlsafe(24) if test else getpass.getpass(f"为 {EMAIL} 设置临时密码（输入时隐藏） ")
    operator("user", "create", "--email", EMAIL, "--password-stdin", data=password + "\n")
    operator("profile", "set", "--email", EMAIL, "--stdin", data=profile)
    key = operator("key", "show")

    with subprocess.Popen(
        server + ["serve", "--bind", "127.0.0.1:0"], stdout=subprocess.PIPE, text=True
    ) as process:
        try:
            announcement = process.stdout.readline().strip()
            if not announcement.startswith("dingo-server listening on http://127.0.0.1:"):
                raise RuntimeError("本地服务启动失败")
            url = announcement.split()[-1]
            if test:
                env = dict(os.environ, DINGO_SERVER_BIN=str(SERVER),
                           DINGO_TEST_API_URL=url, DINGO_TEST_CONFIG_KEY=key,
                           DINGO_TEST_EMAIL=EMAIL, DINGO_TEST_PASSWORD=password)
                subprocess.run(
                    ["cargo", "test", "--locked", "--manifest-path", "ext/dingo-native/Cargo.toml",
                     "--test", "live_server_integration", "--", "--ignored"],
                    env=env, check=True,
                )
            else:
                print(f"本地服务已启动，请使用 {EMAIL} 登录。按 ⌘Q 退出 Dingo 后清理临时服务。")
                env = dict(os.environ, DINGO_API_URL=url, DINGO_CONFIG_KEY=key,
                           DINGO_DATA_DIR=str(Path(directory) / "client"))
                subprocess.run([str(client)], env=env, check=True)
        finally:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--test", action="store_true", help="运行 Rust 联调测试，使用模拟隧道")
    parser.add_argument("--app", type=Path, default=DEFAULT_APP, help="用于联调的 Dingo.app 路径")
    parser.add_argument("--profile", type=Path, help="本次下发的 YAML，默认使用直连规则")
    args = parser.parse_args()
    if not shutil.which("cargo"):
        os.environ["PATH"] = str(Path.home() / ".cargo/bin") + os.pathsep + os.environ["PATH"]
    if not shutil.which("cargo"):
        parser.error("请先安装 Rust 工具链并确保能运行 cargo")
    for variable in ("LIBRARY_PATH", "CPATH"):
        os.environ.pop(variable, None)
    client = args.app.resolve() / "Contents/MacOS/Dingo"
    if not args.test and not client.is_file():
        parser.error(f"找不到 {client}，请先打包或用 --app 指定已安装的 Dingo.app")
    profile = args.profile.read_bytes().decode("utf-8") if args.profile else "mode: rule\nrules:\n  - MATCH,DIRECT\n"
    os.chdir(ROOT)
    subprocess.run(
        ["cargo", "build", "--locked", "--manifest-path", "server/Cargo.toml",
         "--target-dir", str(SERVER.parents[1])], check=True,
    )
    with tempfile.TemporaryDirectory(prefix="dingo-local-") as directory:
        run_local(directory, profile, args.test, client)


if __name__ == "__main__":
    main()
