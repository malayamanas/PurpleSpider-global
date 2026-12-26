#!/usr/bin/env bash
# PurpleSpider 업데이트 스크립트: ① Docker 업데이트(새 이미지를 받아 재구성)  ② 로컬 컴파일 업데이트(바이너리 재빌드)
# install.sh 와 짝을 이룹니다. install 은 최초 설치를, update 는 새 버전으로의 업그레이드를 담당합니다.
# DB 마이그레이션은 직접 실행할 필요가 없습니다. PurpleSpider 는 기동할 때마다 schema.sql 을 멱등하게 다시 돌리므로(ADD COLUMN/CREATE
# INDEX IF NOT EXISTS 포함) "재시작이 곧 마이그레이션"입니다. 데이터(pgdata·keys 볼륨, ./data, ./skills)는 영향을 받지 않습니다.
set -euo pipefail
cd "$(cd "$(dirname "$0")" && pwd)"

info(){ printf '\033[36m[*]\033[0m %s\n' "$*"; }
ok(){   printf '\033[32m[+]\033[0m %s\n' "$*"; }
warn(){ printf '\033[33m[!]\033[0m %s\n' "$*"; }
die(){  printf '\033[31m[x]\033[0m %s\n' "$*" >&2; exit 1; }
ask(){  local p="$1" d="${2:-}" a; read -rp "$p${d:+ [$d]}: " a; echo "${a:-$d}"; }

# ── 선택: 저장소를 최신 코드로 동기화합니다(compose·스크립트·로컬 컴파일 소스가 모두 이걸로 갱신됩니다) ───────
sync_repo(){
  [ -d .git ] && command -v git >/dev/null 2>&1 || { warn "Not a git working copy; skipping git pull"; return; }
  [ "$(ask 'Pull the latest code (git pull --ff-only)? (y/n)' y)" = y ] || return
  if ! git pull --ff-only; then
    warn "git pull could not fast-forward (local changes, or the branches have diverged). Resolve it yourself and try again; continuing with the current code this time"
  fi
}

# ── ① Docker 업데이트 ───────────────────────────────
update_docker(){
  command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1 \
    || die "docker / docker compose not found. Install and deploy with ./install.sh first"
  [ -f .env ] || die ".env not found. Complete the first deployment with ./install.sh first"

  # 선택: 지정한 버전 tag 로 업그레이드합니다(비워 두면 .env 의 PurpleSpider_TAG 를 따르고, 기본값은 latest 입니다)
  local tag; tag="$(ask 'Target image tag (press Enter to use .env / latest)' '')"
  if [ -n "$tag" ]; then
    if grep -q '^PurpleSpider_TAG=' .env; then
      sed -i.bak "s|^PurpleSpider_TAG=.*|PurpleSpider_TAG=${tag}|" .env && rm -f .env.bak
    else
      printf '\nPurpleSpider_TAG=%s\n' "$tag" >> .env
    fi
    ok "Set PurpleSpider_TAG to ${tag}"
  fi

  # PurpleSpider 만 건드립니다. postgres 는 16-alpine 로 고정이라 따라 올릴 필요가 없습니다(받아 봐야 대역폭 낭비이고,
  # 메이저 버전이 바뀌면 호환성 위험도 있습니다). PurpleSpider 는 depends_on postgres 를 선언하므로 서비스명을 붙여
  # up 하면 pg 가 안 떠 있을 때 자동으로 띄우고, 이미 떠 있으면 그대로 두고 재구성하지 않습니다.
  info "Pulling the new image (PurpleSpider only)..."
  if ! docker compose pull PurpleSpider; then
    warn "Could not pull the image ghcr.io/malayamanas/purplespider-global (check that the tag is a published release tag and that the network works)"
    die "Image update failed. You can also update with \"2) Local update (recompile with go)\""
  fi
  info "Recreating and starting (PurpleSpider migrates the schema automatically on restart)..."
  docker compose up -d PurpleSpider
  ok "Update complete → http://localhost:8787"
  info "View logs: docker compose logs -f PurpleSpider"
  info "Clean up old images (optional): docker image prune -f"
}

# ── ② 로컬 컴파일 업데이트 ──────────────────────────────
update_local(){
  command -v go >/dev/null 2>&1 || die "Go not found (>=1.26): https://go.dev/dl/"
  [ -f config.json ] || warn "config.json not found. For a first deployment, use ./install.sh"
  ok "Go: $(go version)"

  if command -v npm >/dev/null 2>&1; then
    info "Rebuilding the static frontend..."
    ( cd web && npm ci && npm run build:static )
    rm -rf server/webui/dist && cp -r web/out server/webui/dist
    info "Recompiling the single binary with the frontend embedded..."
    CGO_ENABLED=0 go build -tags embedui -trimpath -o PurpleSpider ./cmd/PurpleSpider
  else
    warn "npm not found. Compiling the backend only, without the embedded frontend (run the frontend separately with npm run dev)"
    CGO_ENABLED=0 go build -o PurpleSpider ./cmd/PurpleSpider
  fi
  ok "Compiled → ./PurpleSpider"
  warn "Restart the running PurpleSpider process to apply the change (it migrates the schema automatically on restart)"
}

echo "=============================="
echo "  PurpleSpider update"
echo "  1) Docker update (pull the new image and recreate)"
echo "  2) Local update (recompile with go)"
echo "=============================="
case "$(ask 'Choice' 1)" in
  1) sync_repo; update_docker ;;
  2) sync_repo; update_local ;;
  *) die "Invalid choice" ;;
esac
