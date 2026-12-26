#!/usr/bin/env bash
# PurpleSpider cross-platform release builder.
#
# The default mode builds one target and embeds the already-exported frontend.
# `./build.sh --release` builds and packages all supported desktop/server targets.
#
# Environment variables:
#   PurpleSpider_TARGET_OS=linux             One target OS in single-target mode.
#   PurpleSpider_TARGET_ARCH=amd64           One target arch in single-target mode.
#   PurpleSpider_TARGETS=linux/amd64,...     Comma-separated targets for multi-target mode.
#   PurpleSpider_BUILD_VERSION=v0.3.3        Version embedded in the binary and archive name.
#   PurpleSpider_OUTPUT=/path/to/PurpleSpider       Explicit binary path in single-target mode.
#   PurpleSpider_OUTPUT_DIR=dist             Directory for default binary paths.
#   PurpleSpider_PACKAGE=1                   Create a zip archive for each target.
#   PurpleSpider_PACKAGE_DIR=dist            Directory for release archives.
#   PurpleSpider_COMPRESS=off                UPX mode: off, auto, or required.
#   PurpleSpider_UPX_ARGS="--best --lzma"    Arguments passed to UPX.
#   PurpleSpider_SKIP_FRONTEND=1             Reuse server/webui/dist (for CI artifact builds).
#   PurpleSpider_SKIP_NPM_CI=1               Skip npm ci while rebuilding the frontend.
#   PurpleSpider_GOSUMDB=sum.golang.org      Go checksum database.
set -euo pipefail

cd "$(cd "$(dirname "$0")" && pwd)"

info() { printf '\033[36m[*]\033[0m %s\n' "$*"; }
ok() { printf '\033[32m[+]\033[0m %s\n' "$*"; }
warn() { printf '\033[33m[!]\033[0m %s\n' "$*" >&2; }
die() { printf '\033[31m[x]\033[0m %s\n' "$*" >&2; exit 1; }

usage() {
  cat <<'EOF'
Usage:
  ./build.sh                         Compile for the current OS and architecture
  ./build.sh --target linux/amd64   Compile one specified target
  ./build.sh --release               Compile and package every supported target

Options:
  --release              Build the Linux, macOS and Windows amd64/arm64 targets and create zips
  --target OS/ARCH       Specify a single target, e.g. windows/amd64
  --upx                  Force UPX compression of the binary (may affect compatibility on some Linux systems)
  --no-compress          Skip UPX; shrink with the Go linker only, then compress the zip
  --help                 Show this help

The multi-target list can be overridden with PurpleSpider_TARGETS, e.g.:
  PurpleSpider_TARGETS=linux/amd64,windows/amd64 ./build.sh --release
EOF
}

RELEASE_TARGETS_DEFAULT="linux/amd64,linux/arm64,darwin/amd64,darwin/arm64,windows/amd64"
PurpleSpider_RELEASE="${PurpleSpider_RELEASE:-0}"
PurpleSpider_COMPRESS="${PurpleSpider_COMPRESS:-off}"
PurpleSpider_PACKAGE="${PurpleSpider_PACKAGE:-0}"

while [ "$#" -gt 0 ]; do
  case "$1" in
    --release)
      PurpleSpider_RELEASE=1
      PurpleSpider_PACKAGE=1
      shift
      ;;
    --target)
      [ "$#" -ge 2 ] || die "--target requires an OS/ARCH argument"
      target_arg="$2"
      case "$target_arg" in
        */*)
          PurpleSpider_TARGET_OS="${target_arg%%/*}"
          PurpleSpider_TARGET_ARCH="${target_arg##*/}"
          PurpleSpider_TARGETS="$target_arg"
          ;;
        *) die "The target must be in OS/ARCH form, e.g. linux/amd64" ;;
      esac
      shift 2
      ;;
    --no-compress)
      PurpleSpider_COMPRESS=0
      shift
      ;;
    --upx)
      PurpleSpider_COMPRESS=required
      shift
      ;;
    --help|-h)
      usage
      exit 0
      ;;
    *) die "Unknown argument: $1 (see --help for usage)" ;;
  esac
done

command -v go >/dev/null 2>&1 || die "Go not found (this project requires Go 1.26 or later)"

PurpleSpider_GOSUMDB="${PurpleSpider_GOSUMDB:-sum.golang.org}"
if [ -z "${PurpleSpider_BUILD_VERSION:-}" ]; then
  if command -v git >/dev/null 2>&1 && git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    PurpleSpider_BUILD_VERSION="$(git describe --tags --always --dirty)"
  else
    PurpleSpider_BUILD_VERSION="dev"
  fi
fi
# Release tags are commonly passed as v0.3.3; keep the binary version consistent.
PurpleSpider_BUILD_VERSION="${PurpleSpider_BUILD_VERSION#v}"
PurpleSpider_OUTPUT_DIR="${PurpleSpider_OUTPUT_DIR:-dist}"
PurpleSpider_PACKAGE_DIR="${PurpleSpider_PACKAGE_DIR:-$PurpleSpider_OUTPUT_DIR}"
PurpleSpider_UPX_ARGS="${PurpleSpider_UPX_ARGS:---best --lzma}"

if [ "${PurpleSpider_RELEASE}" = "1" ]; then
  PurpleSpider_TARGETS="${PurpleSpider_TARGETS:-$RELEASE_TARGETS_DEFAULT}"
else
  PurpleSpider_TARGET_OS="${PurpleSpider_TARGET_OS:-$(GOSUMDB="$PurpleSpider_GOSUMDB" go env GOOS)}"
  PurpleSpider_TARGET_ARCH="${PurpleSpider_TARGET_ARCH:-$(GOSUMDB="$PurpleSpider_GOSUMDB" go env GOARCH)}"
  PurpleSpider_TARGETS="${PurpleSpider_TARGETS:-${PurpleSpider_TARGET_OS}/${PurpleSpider_TARGET_ARCH}}"
fi

if [ "${PurpleSpider_SKIP_FRONTEND:-0}" = "1" ]; then
  [ -d server/webui/dist ] || die "PurpleSpider_SKIP_FRONTEND=1 is set but server/webui/dist does not exist"
else
  command -v npm >/dev/null 2>&1 || die "npm not found (the static frontend build requires Node.js/npm)"
  command -v rsync >/dev/null 2>&1 || die "rsync not found"
  info "Building the static frontend assets"
  if [ "${PurpleSpider_SKIP_NPM_CI:-0}" != "1" ]; then
    (cd web && npm ci)
  fi
  (cd web && npm run build:static)
  info "Syncing the frontend assets to server/webui/dist"
  mkdir -p server/webui/dist
  rsync -a --delete web/out/ server/webui/dist/
fi

compress_binary() {
  binary="$1"
  goos="$2"
  case "$PurpleSpider_COMPRESS" in
    0|off|false|none)
      info "Skipping UPX: $binary"
      return 0
      ;;
    auto|required|true|1) ;;
    *) die "PurpleSpider_COMPRESS must be one of off, auto, required" ;;
  esac

  if ! command -v upx >/dev/null 2>&1; then
    if [ "$PurpleSpider_COMPRESS" = "required" ]; then
      die "PurpleSpider_COMPRESS=required is set but upx was not found"
    fi
    warn "upx not found; keeping the linker-compressed binary: $binary"
    return 0
  fi

  before=$(wc -c < "$binary" | tr -d ' ')
  upx_args="$PurpleSpider_UPX_ARGS"
  [ "$goos" = "darwin" ] && upx_args="$upx_args --force-macos"
  # shellcheck disable=SC2086
  if ! upx $upx_args -- "$binary"; then
    if [ "$PurpleSpider_COMPRESS" = "required" ]; then
      die "UPX compression failed: $binary"
    fi
    warn "UPX does not support this target format; keeping the uncompressed binary: $binary"
    return 0
  fi
  after=$(wc -c < "$binary" | tr -d ' ')
  ok "UPX compression done: $binary (${before} -> ${after} bytes)"
}

package_binary() {
  binary="$1"
  goos="$2"
  goarch="$3"
  package_name="PurpleSpider-${PurpleSpider_BUILD_VERSION}-${goos}-${goarch}"
  package_root="${PurpleSpider_PACKAGE_DIR}/${package_name}"
  archive="${PurpleSpider_PACKAGE_DIR}/${package_name}.zip"

  command -v zip >/dev/null 2>&1 || die "Packaging requires zip"
  rm -rf "$package_root" "$archive"
  mkdir -p "$package_root"
  cp "$binary" "$package_root/"
  # 데몬 시작 스크립트가 정식 진입점입니다. 화면의 원클릭 업데이트는 프로세스가 종료된 뒤 이 스크립트가 다시 띄워 줘야 동작하고,
  # PurpleSpider 본체를 직접 실행하면 업데이트 후 다시 기동되지 않습니다. 대상 시스템에 맞는 한 벌만 포함합니다.
  if [ "$goos" = "windows" ]; then
    cp start.bat "$package_root/"
  else
    cp start.sh "$package_root/"
    chmod +x "$package_root/start.sh"
  fi
  cp -R skills "$package_root/"
  cp config.example.json "$package_root/"
  if [ -f README.md ]; then cp README.md "$package_root/"; fi
  (cd "$PurpleSpider_PACKAGE_DIR" && zip -q -r -9 "$(basename "$archive")" "$(basename "$package_root")")
  rm -rf "$package_root"
  ok "Release archive: $archive"
}

build_target() {
  target="$1"
  case "$target" in
    */*) ;;
    *) die "Invalid target: $target (must be in OS/ARCH form)" ;;
  esac
  goos="${target%%/*}"
  goarch="${target##*/}"
  case "$goos" in
    linux|darwin|windows) ;;
    *) die "Unsupported OS: $goos (linux, darwin and windows are supported)" ;;
  esac

  binary_name="PurpleSpider"
  [ "$goos" = "windows" ] && binary_name="PurpleSpider.exe"
  if [ -n "${PurpleSpider_OUTPUT:-}" ] && [ "$PurpleSpider_RELEASE" != "1" ]; then
    output="$PurpleSpider_OUTPUT"
  else
    output="${PurpleSpider_OUTPUT_DIR}/PurpleSpider-${goos}-${goarch}/${binary_name}"
  fi
  mkdir -p "$(dirname "$output")"

  info "Compiling ${goos}/${goarch}, version ${PurpleSpider_BUILD_VERSION}"
  GOSUMDB="$PurpleSpider_GOSUMDB" \
  CGO_ENABLED=0 \
  GOOS="$goos" \
  GOARCH="$goarch" \
  go build \
    -tags embedui \
    -trimpath \
    -ldflags "-s -w -buildid= -X main.version=${PurpleSpider_BUILD_VERSION}" \
    -o "$output" \
    ./cmd/PurpleSpider

  compress_binary "$output" "$goos"
  if command -v file >/dev/null 2>&1; then file "$output"; fi
  if [ "$PurpleSpider_PACKAGE" = "1" ]; then package_binary "$output" "$goos" "$goarch"; fi
  ok "Compiled: $output"
}

write_checksums() {
  [ "$PurpleSpider_PACKAGE" = "1" ] || return 0
  checksum_file="$PurpleSpider_PACKAGE_DIR/SHA256SUMS"
  if command -v sha256sum >/dev/null 2>&1; then
    (cd "$PurpleSpider_PACKAGE_DIR" && for archive in *.zip; do sha256sum "$archive"; done > "$(basename "$checksum_file")")
  elif command -v shasum >/dev/null 2>&1; then
    (cd "$PurpleSpider_PACKAGE_DIR" && for archive in *.zip; do shasum -a 256 "$archive"; done > "$(basename "$checksum_file")")
  else
    warn "Neither sha256sum nor shasum was found; skipping SHA256SUMS"
    return 0
  fi
  ok "Checksum file: $checksum_file"
}

mkdir -p "$PurpleSpider_OUTPUT_DIR"
if [ "$PurpleSpider_PACKAGE" = "1" ]; then mkdir -p "$PurpleSpider_PACKAGE_DIR"; fi

old_ifs="$IFS"
IFS=','
read -r -a targets <<< "$PurpleSpider_TARGETS"
IFS="$old_ifs"
[ "${#targets[@]}" -gt 0 ] || die "PurpleSpider_TARGETS must not be empty"
for target in "${targets[@]}"; do
  target="${target//[[:space:]]/}"
  [ -n "$target" ] || continue
  build_target "$target"
done

if [ "$PurpleSpider_PACKAGE" = "1" ]; then
  write_checksums
  info "Release packages created in: $PurpleSpider_PACKAGE_DIR"
fi
