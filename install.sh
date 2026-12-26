#!/usr/bin/env bash
# PurpleSpider 설치 스크립트: ① 전부 Docker  ② 로컬 컴파일 실행
set -euo pipefail
cd "$(cd "$(dirname "$0")" && pwd)"

info(){ printf '\033[36m[*]\033[0m %s\n' "$*"; }
ok(){   printf '\033[32m[+]\033[0m %s\n' "$*"; }
warn(){ printf '\033[33m[!]\033[0m %s\n' "$*"; }
die(){  printf '\033[31m[x]\033[0m %s\n' "$*" >&2; exit 1; }
ask(){  local p="$1" d="${2:-}" a; read -rp "$p${d:+ [$d]}: " a; echo "${a:-$d}"; }
rand(){ head -c 18 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 24; }

# ── docker 환경 감지 / 자동 설치 ──────────────────
ensure_docker(){
  if command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; then
    ok "docker and docker compose found"; return
  fi
  warn "docker / docker compose not found"
  case "$(uname -s)" in
    Linux)
      if [ "$(ask 'Install Docker automatically? (y/n)' y)" = y ]; then
        curl -fsSL https://get.docker.com | sh
        sudo usermod -aG docker "$USER" || true
        ok "Docker installed (log in again for the user-group change to apply without sudo)"
      else
        die "Install docker yourself, then run this again"
      fi ;;
    Darwin) die "On macOS, install Docker Desktop: https://www.docker.com/products/docker-desktop/" ;;
    *)      die "Install docker yourself, then run this again" ;;
  esac
}

# ── ① 전부 Docker ──────────────────────────────
install_docker(){
  ensure_docker
  if [ ! -f .env ]; then
    cp .env.example .env 2>/dev/null || true
    local pw key
    pw="$(ask 'Postgres password (press Enter to generate a random one)' "$(rand)")"
    key="$(ask 'ANTHROPIC_API_KEY (optional; can be set later in the UI)' '')"
    sed -i.bak "s|^POSTGRES_PASSWORD=.*|POSTGRES_PASSWORD=${pw}|" .env
    sed -i.bak "s|^ANTHROPIC_API_KEY=.*|ANTHROPIC_API_KEY=${key}|" .env
    rm -f .env.bak
    ok "Created the .env file (POSTGRES_PASSWORD set)"
  else
    info "Using the existing .env file"
  fi
  info "Pulling the image and starting..."
  docker compose pull || true
  if ! docker compose up -d; then
    warn "Could not pull or start the image ghcr.io/malayamanas/purplespider-global (check that PurpleSpider_TAG in .env is a published tag and that the network works)"
    warn "You can also run this script again and choose \"2) Run locally (compile with go)\", or build via the README \"single-binary build from source\" path"
    die "Docker Compose (all-in-Docker) start failed"
  fi
  ok "Started → http://localhost:8787"
  info "On first visit, enter the \"setup token\" on the /setup screen to create the admin password"
  info "Find the setup token: docker compose logs PurpleSpider | grep -F '[auth]'   (published on 127.0.0.1 by default; change it with PurpleSpider_BIND in .env)"
  info "View logs: docker compose logs -f PurpleSpider"
}

# ── ② 로컬 컴파일 실행 ────────────────────────────
install_local(){
  echo "Database setup:"
  echo "  1) Connect to an existing PostgreSQL"
  echo "  2) Start a PostgreSQL with Docker (requires docker)"
  case "$(ask 'Choice' 1)" in
    2)
      ensure_docker
      local pw; pw="$(ask 'Postgres password (press Enter for a random one)' "$(rand)")"
      docker run -d --name PurpleSpider-pg -p 5432:5432 \
        -e POSTGRES_USER=PurpleSpider -e POSTGRES_PASSWORD="$pw" -e POSTGRES_DB=PurpleSpider \
        -v PurpleSpider-pg:/var/lib/postgresql/data postgres:16-alpine
      DB_HOST=127.0.0.1 DB_PORT=5432 DB_USER=PurpleSpider DB_PASS="$pw" DB_NAME=PurpleSpider DB_SSL=disable ;;
    *)
      DB_HOST="$(ask 'Database host' 127.0.0.1)"
      DB_PORT="$(ask 'Port' 5432)"
      DB_USER="$(ask 'User' PurpleSpider)"
      DB_PASS="$(ask 'Password' '')"
      DB_NAME="$(ask 'Database name' PurpleSpider)"
      DB_SSL="$(ask 'sslmode (disable/require)' disable)" ;;
  esac

  # config.json 생성
  cat > config.json <<JSON
{
  "database": {
    "host": "${DB_HOST}",
    "port": ${DB_PORT},
    "user": "${DB_USER}",
    "password": "${DB_PASS}",
    "dbname": "${DB_NAME}",
    "sslmode": "${DB_SSL}"
  }
}
JSON
  ok "Created the config.json file"

  # go 환경 확인
  command -v go >/dev/null 2>&1 || die "Go not found. Install Go (>=1.26) first: https://go.dev/dl/"
  ok "Go: $(go version)"

  # 프런트엔드를 내장하려면 node 로 정적 산출물을 만들어야 합니다
  if command -v npm >/dev/null 2>&1; then
    info "Building the static frontend..."
    ( cd web && npm ci && npm run build:static )
    rm -rf server/webui/dist && mkdir -p server/webui && cp -r web/out server/webui/dist
    info "Compiling a single binary with the frontend embedded..."
    CGO_ENABLED=0 go build -tags embedui -trimpath -o PurpleSpider ./cmd/PurpleSpider
  else
    warn "npm not found: compiling the backend only, without the embedded frontend (run the frontend separately with npm run dev)"
    CGO_ENABLED=0 go build -o PurpleSpider ./cmd/PurpleSpider
  fi
  ok "Compiled → ./PurpleSpider"

  info "Starting... (Ctrl-C to stop). It binds to 127.0.0.1:8787 by default; on first visit, enter the [auth] setup token from the log below on the /setup screen"
  ./PurpleSpider
}

echo "=============================="
echo "  PurpleSpider install"
echo "  1) All-in-Docker install"
echo "  2) Run locally (compile with go)"
echo "=============================="
case "$(ask 'Choice' 1)" in
  1) install_docker ;;
  2) install_local ;;
  *) die "Invalid choice" ;;
esac
