#!/usr/bin/env bash
#
# CLV3000 .deb 打包脚本（Debian / Ubuntu）
#
# 用法：
#   ./packaging/build-deb.sh                 # 编译 release 并打包
#   ./packaging/build-deb.sh --no-build      # 复用已有 target/release/clv3000
#   ./packaging/build-deb.sh -o dist         # 指定输出目录
#
# 可覆盖的环境变量：
#   VERSION          覆盖 Cargo.toml 里的版本号
#   DEB_REVISION     Debian 修订号，默认 1（最终版本形如 1.3.1-1）
#   DEB_ARCH         覆盖架构（默认 dpkg --print-architecture）
#   DEB_MAINTAINER   维护者信息（默认取 git config，再退到占位值）
#   DEB_HOMEPAGE     可选 Homepage 字段
#   CARGO_TARGET_DIR 自定义 cargo 输出目录
#
# 依赖：cargo / dpkg-deb；图标缓存刷新命令（update-desktop-database、
# gtk-update-icon-cache）由 postinst/postrm 在目标机上按需调用。
#
# 说明：
# - 本包只包含应用本体，不捆绑 ClamAV。运行时优先使用 apt 安装的
#   clamav / clamav-freshclam（Recommends），应用内也提供 apt 安装引导。
# - 图标源文件 assets/icons/icon_app.png 为 512x504，放到 hicolor/512x512
#   目录下；桌面环境会按实际像素缩放，不影响显示。

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

OUTPUT_DIR="$ROOT/dist"
DO_BUILD=1

usage() {
    cat <<'EOF'
CLV3000 .deb 打包脚本（Debian / Ubuntu）

用法：
  ./packaging/build-deb.sh                 # 编译 release 并打包
  ./packaging/build-deb.sh --no-build      # 复用已有 target/release/clv3000
  ./packaging/build-deb.sh -o dist         # 指定输出目录

可覆盖的环境变量：
  VERSION          覆盖 Cargo.toml 里的版本号
  DEB_REVISION     Debian 修订号，默认 1（最终版本形如 1.3.1-1）
  DEB_ARCH         覆盖架构（默认 dpkg --print-architecture）
  DEB_MAINTAINER   维护者信息（默认取 git config，再退到占位值）
  DEB_HOMEPAGE     可选 Homepage 字段
  CARGO_TARGET_DIR 自定义 cargo 输出目录

依赖：cargo / dpkg-deb
EOF
}

die() {
    echo "error: $*" >&2
    exit 1
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        -o|--output)
            [[ $# -ge 2 ]] || die "--output 需要一个目录参数"
            OUTPUT_DIR="$2"
            shift 2
            ;;
        --no-build)
            DO_BUILD=0
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            die "未知参数：$1（用 --help 查看用法）"
            ;;
    esac
done

command -v dpkg-deb >/dev/null 2>&1 || die "缺少 dpkg-deb，请先安装 dpkg-dev"
command -v cargo >/dev/null 2>&1 || die "缺少 cargo"

VERSION="${VERSION:-$(awk -F'"' '/^version = /{print $2; exit}' Cargo.toml)}"
[[ -n "$VERSION" ]] || die "无法从 Cargo.toml 读取版本号"

REVISION="${DEB_REVISION:-1}"
PKG_VERSION="${VERSION}-${REVISION}"

if [[ -n "${DEB_ARCH:-}" ]]; then
    ARCH="$DEB_ARCH"
elif command -v dpkg >/dev/null 2>&1; then
    ARCH="$(dpkg --print-architecture)"
else
    case "$(uname -m)" in
        x86_64) ARCH=amd64 ;;
        aarch64|arm64) ARCH=arm64 ;;
        armv7l|armhf) ARCH=armhf ;;
        riscv64) ARCH=riscv64 ;;
        *) die "无法识别架构 $(uname -m)，请用 DEB_ARCH 指定" ;;
    esac
fi

if [[ -n "${DEB_MAINTAINER:-}" ]]; then
    MAINTAINER="$DEB_MAINTAINER"
else
    GIT_NAME="$(git config user.name 2>/dev/null || true)"
    GIT_EMAIL="$(git config user.email 2>/dev/null || true)"
    if [[ -n "$GIT_NAME" && -n "$GIT_EMAIL" ]]; then
        MAINTAINER="$GIT_NAME <$GIT_EMAIL>"
    else
        MAINTAINER="CLV3000 Maintainers <clv3000@localhost>"
    fi
fi

HOMEPAGE="${DEB_HOMEPAGE:-}"
TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT/target}"
BIN="$TARGET_DIR/release/clv3000"
AGENT_BIN="$TARGET_DIR/release/clv3000-agent"
DNS_BIN="$TARGET_DIR/release/clv3000-dns"

if [[ "$DO_BUILD" -eq 1 ]]; then
    echo "==> cargo build --release --locked"
    cargo build --release --locked
else
    echo "==> 跳过编译，复用 $BIN 与 $AGENT_BIN"
fi
# 用 -s 而不是 -x：cargo 指纹损坏时可能留下 0 字节但带执行位的文件，
# 直接打包会生成一个「安装成功但运行即崩」的坏包。
for bin in "$BIN" "$AGENT_BIN" "$DNS_BIN"; do
    [[ -s "$bin" ]] || die "可执行文件不存在或为空：$bin（去掉 --no-build 重新编译）"
    if command -v file >/dev/null 2>&1 && ! file "$bin" | grep -q 'ELF'; then
        die "$bin 不是有效的 ELF 可执行文件"
    fi
done

STAGE="$(mktemp -d "${TMPDIR:-/tmp}/clv3000-deb.XXXXXX")"
trap 'rm -rf "$STAGE"' EXIT

echo "==> 复制文件到 $STAGE"
install -Dm755 "$BIN" "$STAGE/usr/bin/clv3000"
install -Dm755 "$AGENT_BIN" "$STAGE/usr/bin/clv3000-agent"
install -Dm755 "$DNS_BIN" "$STAGE/usr/bin/clv3000-dns"
install -Dm644 assets/icons/icon_app.png \
    "$STAGE/usr/share/icons/hicolor/512x512/apps/clv3000.png"
install -Dm644 assets/icons/icon_app.png "$STAGE/usr/share/pixmaps/clv3000.png"
install -Dm644 README.md "$STAGE/usr/share/doc/clv3000/README.md"
install -Dm644 LICENSE "$STAGE/usr/share/doc/clv3000/copyright"

mkdir -p "$STAGE/usr/share/applications"
cat > "$STAGE/usr/share/applications/clv3000.desktop" <<'EOF'
[Desktop Entry]
Type=Application
Name=CLV3000
GenericName=Antivirus Scanner
Comment=Lightweight on-demand antivirus scanner
Exec=clv3000
Icon=clv3000
Terminal=false
Categories=System;Security;
Keywords=antivirus;virus;scan;security;clamav;
# 应用不实现 freedesktop 启动通知（不会发送 startup id / activation token）。
# 写 true 会让 GNOME Shell 一直等一个永远不会完成的启动序列，表现为点图标后
# 「迟迟没反应/窗口不出现」；写成 false 让桌面环境直接以窗口出现为准。
StartupNotify=false
StartupWMClass=clv3000
EOF
chmod 0644 "$STAGE/usr/share/applications/clv3000.desktop"

# Debian changelog（本地打包不进入 Debian 源码流程，但补上更完整）
{
    cat <<EOF
clv3000 (${PKG_VERSION}) unstable; urgency=medium

  * Upstream release ${VERSION}.

 -- ${MAINTAINER}  $(date -R)
EOF
} | gzip -9n > "$STAGE/usr/share/doc/clv3000/changelog.Debian.gz"
chmod 0644 "$STAGE/usr/share/doc/clv3000/changelog.Debian.gz"

INSTALLED_SIZE="$(du -sk "$STAGE/usr" | awk '{print $1}')"

mkdir -p "$STAGE/DEBIAN"
{
    cat <<EOF
Package: clv3000
Version: ${PKG_VERSION}
Section: utils
Priority: optional
Architecture: ${ARCH}
Maintainer: ${MAINTAINER}
Installed-Size: ${INSTALLED_SIZE}
Depends: libc6, libgcc-s1, libfontconfig1, libgl1, libegl1, libx11-6, libxcursor1, libxrandr2, libxi6, libxkbcommon0, libxkbcommon-x11-0, libwayland-client0, libwayland-cursor0, libwayland-egl1
Recommends: clamav, clamav-freshclam
Description: Lightweight on-demand antivirus scanner for Linux
 CLV3000 is a fast, native on-demand virus scanner powered by ClamAV.
 It scans files and folders on demand and can quarantine detections.
 .
 The scanner uses the distribution's ClamAV engine and the
 clamav-freshclam updater; both can be installed from inside the app.
EOF
    if [[ -n "$HOMEPAGE" ]]; then
        echo "Homepage: $HOMEPAGE"
    fi
} > "$STAGE/DEBIAN/control"
chmod 0644 "$STAGE/DEBIAN/control"

cat > "$STAGE/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e

if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database -q /usr/share/applications || true
fi
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
    gtk-update-icon-cache -q -t -f /usr/share/icons/hicolor || true
fi

exit 0
EOF
chmod 0755 "$STAGE/DEBIAN/postinst"

cat > "$STAGE/DEBIAN/postrm" <<'EOF'
#!/bin/sh
set -e

if [ "$1" = "remove" ] || [ "$1" = "purge" ]; then
    # 实时监控服务是运行期由应用安装的；卸载包时必须停掉并清掉 unit，
    # 否则 /usr/bin/clv3000 已经不存在，服务还会在下次开机以 root 启动。
    if [ -f /etc/systemd/system/clv3000-clamonacc.service ]; then
        systemctl disable --now clv3000-clamonacc.service >/dev/null 2>&1 || true
        rm -f /etc/systemd/system/clv3000-clamonacc.service
        systemctl daemon-reload >/dev/null 2>&1 || true
    fi
    # SecureNet 的 DNS 服务同样由应用在运行期安装。停服务后它不会走 Drop 还原，
    # 而是把 journal 留在 /var/lib/clv3000/osdns；用 root 副本 recover 一次，
    # 把用户原来的 DNS 恢复回来，再删除 unit / 二进制 / journal。
    if [ -x /usr/lib/clv3000/clv3000-dns ]; then
        systemctl disable --now clv3000-dns.service >/dev/null 2>&1 || true
        /usr/lib/clv3000/clv3000-dns recover >/dev/null 2>&1 || true
    fi
    if [ -f /etc/systemd/system/clv3000-dns.service ]; then
        rm -f /etc/systemd/system/clv3000-dns.service
        systemctl daemon-reload >/dev/null 2>&1 || true
    fi
    rm -f /usr/lib/clv3000/clv3000-dns
    rm -rf /var/lib/clv3000/osdns
    rm -f /run/clv3000/dns-status.json
    # 服务进程是 /usr/lib/clv3000 下由 root 拥有的引擎副本（安装脚本复制），
    # 包里的 /usr/bin 二进制删除后它不会自动消失。
    rm -f /usr/lib/clv3000/clv3000-agent
    if command -v update-desktop-database >/dev/null 2>&1; then
        update-desktop-database -q /usr/share/applications || true
    fi
    if command -v gtk-update-icon-cache >/dev/null 2>&1; then
        gtk-update-icon-cache -q -t -f /usr/share/icons/hicolor || true
    fi
fi

if [ "$1" = "purge" ]; then
    rm -rf /etc/clv3000 /var/log/clv3000 /var/lib/clv3000
fi

exit 0
EOF
chmod 0755 "$STAGE/DEBIAN/postrm"

# 统一目录权限：mktemp 的根目录是 0700，直接打进去会让包内 ./ 变成 0700；
# 同时避免 umask 不同导致 usr/share/applications 变成 0775。
find "$STAGE" -type d -exec chmod 0755 {} +

mkdir -p "$OUTPUT_DIR"
OUT_DEB="$OUTPUT_DIR/clv3000_${PKG_VERSION}_${ARCH}.deb"
rm -f "$OUT_DEB"

echo "==> 生成 $OUT_DEB"
if dpkg-deb --help 2>&1 | grep -q -- '--root-owner-group'; then
    dpkg-deb --root-owner-group -Zxz --build "$STAGE" "$OUT_DEB"
elif command -v fakeroot >/dev/null 2>&1; then
    fakeroot dpkg-deb -Zxz --build "$STAGE" "$OUT_DEB"
else
    echo "warning: 当前 dpkg-deb 不支持 --root-owner-group 且没有 fakeroot，包内文件属主可能不是 root" >&2
    dpkg-deb -Zxz --build "$STAGE" "$OUT_DEB"
fi

echo
dpkg-deb --info "$OUT_DEB"
echo
echo "==> 文件列表"
dpkg-deb --contents "$OUT_DEB"
echo
echo "完成：$OUT_DEB"
echo "安装：sudo apt install \"$OUT_DEB\""
