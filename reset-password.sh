#!/usr/bin/env bash
# =============================================================================
# PurpleSpider admin password reset script
#
# The login username is always PurpleSpider. The password is stored as a bcrypt hash under the
# auth.password_hash key of the database settings table. This script connects to the database, generates a
# bcrypt hash inside the DB with pgcrypto and writes it back to that key. Fully compatible with the backend login check (golang.org/x/crypto/bcrypt).
#
# Two deployment modes:
#   local (default) -- connect to the database directly with psql on the host. Connection details are taken in this order:
#                      command-line arguments > --dsn/$PurpleSpider_PG_DSN > database.* in config.json
#   docker          -- run psql inside the postgres container with `docker compose exec` (or `docker exec`)
#                      (compose does not publish 5432 to the host by default, so it runs inside the container).
#
# Examples:
#   ./reset-password.sh                          # local; read config.json/environment automatically and prompt for the new password
#   ./reset-password.sh -p 'NewPass!'            # local; give the new password directly
#   ./reset-password.sh --dsn postgres://u:p@h:5432/PurpleSpider
#   ./reset-password.sh -H 127.0.0.1 -P 5433 -U autopentest -W pass -d PurpleSpider
#   ./reset-password.sh -m docker                # docker deployment (reads POSTGRES_* from .env)
#   ./reset-password.sh -m docker -c pg-container-name --exec docker
#
# Security: the new password is passed via an environment variable + psql \getenv (it never appears in the process argv) and
# auto-escaped with :'var' (prevents SQL injection). The database password is passed via PGPASSWORD, so it also stays out of argv.
# =============================================================================
set -euo pipefail

PASS_KEY="auth.password_hash"
BCRYPT_COST=10

MODE=""            # local | docker (empty = auto-detect)
DSN=""
HOST="" PORT="" USER="" DBPASS="" DBNAME="" SSLMODE=""
CONFIG=""
CONTAINER=""       # postgres service/container name in docker mode (default: postgres)
EXEC_KIND=""       # compose | docker (which exec to use in docker mode; empty = auto)
NEWPASS=""
ASSUME_YES=0

die() { echo "Error: $*" >&2; exit 1; }
info() { echo "· $*" >&2; }

usage() { sed -n '2,25p' "$0" | sed 's/^# \{0,1\}//'; exit 0; }

# ---- 인자 파싱 -------------------------------------------------------------
while [[ $# -gt 0 ]]; do
  case "$1" in
    -m|--mode)        MODE="${2:-}"; shift 2 ;;
    --dsn)            DSN="${2:-}"; shift 2 ;;
    -H|--host)        HOST="${2:-}"; shift 2 ;;
    -P|--port)        PORT="${2:-}"; shift 2 ;;
    -U|--user)        USER="${2:-}"; shift 2 ;;
    -W|--db-password) DBPASS="${2:-}"; shift 2 ;;
    -d|--dbname)      DBNAME="${2:-}"; shift 2 ;;
    --sslmode)        SSLMODE="${2:-}"; shift 2 ;;
    --config)         CONFIG="${2:-}"; shift 2 ;;
    -c|--container)   CONTAINER="${2:-}"; shift 2 ;;
    --exec)           EXEC_KIND="${2:-}"; shift 2 ;;
    -p|--new-password) NEWPASS="${2:-}"; shift 2 ;;
    -y|--yes)         ASSUME_YES=1; shift ;;
    -h|--help)        usage ;;
    *) die "Unknown argument: $1 (see -h for usage)" ;;
  esac
done

# ---- config.json 에서 database.* 읽기(local 모드이고 접속 정보를 명시하지 않았을 때만) -----
# python3 로 파싱하는 것을 우선합니다(견고함). python3 가 없으면 grep 으로 대체합니다(config.json 이 정돈된 분리 필드라서).
read_config_json() {
  local path="$1"
  [[ -f "$path" ]] || return 1
  if command -v python3 >/dev/null 2>&1; then
    python3 - "$path" <<'PY'
import json, sys
try:
    d = json.load(open(sys.argv[1])).get("database", {})
except Exception:
    sys.exit(1)
# dsn 을 직접 주거나 필드를 나눠 줄 수 있습니다
if d.get("dsn"):
    print("DSN\t" + d["dsn"]); sys.exit(0)
for k in ("host","port","user","password","dbname","sslmode"):
    if d.get(k) is not None:
        print(k.upper() + "\t" + str(d[k]))
PY
  else
    # 아주 단순한 후순위: 키마다 grep(값은 문자열 또는 숫자)
    local k
    for k in host port user password dbname sslmode; do
      local v
      v=$(grep -oE "\"$k\"[[:space:]]*:[[:space:]]*(\"[^\"]*\"|[0-9]+)" "$path" 2>/dev/null \
            | head -1 | sed -E "s/.*:[[:space:]]*//; s/^\"//; s/\"$//") || true
      [[ -n "$v" ]] && echo -e "${k^^}\t$v"
    done
  fi
}

apply_config_fields() {
  local line key val
  while IFS=$'\t' read -r key val; do
    [[ -z "$key" ]] && continue
    case "$key" in
      DSN)      [[ -z "$DSN" ]] && DSN="$val" ;;
      HOST)     [[ -z "$HOST" ]] && HOST="$val" ;;
      PORT)     [[ -z "$PORT" ]] && PORT="$val" ;;
      USER)     [[ -z "$USER" ]] && USER="$val" ;;
      PASSWORD) [[ -z "$DBPASS" ]] && DBPASS="$val" ;;
      DBNAME)   [[ -z "$DBNAME" ]] && DBNAME="$val" ;;
      SSLMODE)  [[ -z "$SSLMODE" ]] && SSLMODE="$val" ;;
    esac
  done
}

# ---- 모드 자동 판정 ---------------------------------------------------------
if [[ -z "$MODE" ]]; then
  if [[ -n "$DSN$HOST$USER$DBNAME" || -n "${PurpleSpider_PG_DSN:-}" || -f "${CONFIG:-config.json}" ]]; then
    MODE="local"
  elif command -v docker >/dev/null 2>&1 && [[ -f docker-compose.yml ]]; then
    MODE="docker"
  else
    MODE="local"
  fi
fi
info "Deployment mode: $MODE"

# ---- 새 비밀번호 수집 -----------------------------------------------------------
if [[ -z "$NEWPASS" ]]; then
  read -r -s -p "Enter the new password (the username is always PurpleSpider): " NEWPASS; echo >&2
  [[ -n "$NEWPASS" ]] || die "The password must not be empty"
  read -r -s -p "Enter it again to confirm: " NEWPASS2; echo >&2
  [[ "$NEWPASS" == "$NEWPASS2" ]] || die "The two entries do not match"
fi
[[ -n "$NEWPASS" ]] || die "The password must not be empty"

# 환경 변수로 비밀번호를 psql 에 전달합니다(\getenv 로 읽으며 argv/ps 에 들어가지 않습니다)
export PurpleSpider_RESET_NEWPASS="$NEWPASS"

# DB 안에서 bcrypt 를 생성해 upsert 합니다. 비밀번호는 :'newpw' 로 자동 이스케이프됩니다. CREATE EXTENSION 은 멱등이며,
# 데이터베이스 역할에 확장 생성 권한이 없으면 여기서 오류가 납니다(안내는 아래 run 의 실패 분기 참조).
SQL=$(cat <<SQL
\\set ON_ERROR_STOP on
\\getenv newpw PurpleSpider_RESET_NEWPASS
CREATE EXTENSION IF NOT EXISTS pgcrypto;
INSERT INTO settings(key, value)
VALUES ('$PASS_KEY', crypt(:'newpw', gen_salt('bf', $BCRYPT_COST)))
ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now();
SQL
)

# redact_dsn prints a DSN with any password masked, for display only:
# URI userinfo (scheme://user:pass@host), keyword form (password=...) and the
# query parameter (?password=...).
redact_dsn() {
  printf '%s' "$1" | sed -E 's#(://[^:/@]*):[^@]*@#\1:***@#; s#([Pp][Aa][Ss][Ss][Ww][Oo][Rr][Dd]=)[^ &]*#\1***#g'
}

# pct_decode decodes %XX escapes into the variable named by $1 (literal
# backslashes in the input are preserved).
pct_decode() {
  local v="$2"
  v="${v//\\/\\\\}"
  printf -v "$1" '%b' "${v//%/\\x}"
}

# pg_unescape removes libpq backslash escapes (\x -> x) into the variable named by $1.
pg_unescape() {
  local v="$2" out=""
  while [[ -n "$v" ]]; do
    if [[ "${v:0:1}" == "\\" && ${#v} -gt 1 ]]; then
      out+="${v:1:1}"; v="${v:2}"
    else
      out+="${v:0:1}"; v="${v:1}"
    fi
  done
  printf -v "$1" '%s' "$out"
}

# split_dsn_password: move a password out of DSN into PGPASSWORD so it never
# appears in psql's argv (visible in the process list). Handles every form libpq
# accepts:
#   - URI userinfo        postgres://user:pass@host/db     (percent-decoded)
#   - URI query parameter postgres://user@host/db?password=pass  (percent-decoded)
#   - keyword/value       host=h user=u password=pass   or   password='p a\'ss'
# Runs in the current shell (no command substitution) so the export survives.
# If several are present the last one wins, as in libpq.
split_dsn_password() {
  local pw="" found=0 re
  if [[ "$DSN" == *://* ]]; then
    # An unencoded "@" in the password makes the userinfo ambiguous: refuse it
    # rather than guess and risk leaving part of the password in the DSN. The
    # userinfo match can run past "/" and "?", so count "@" over everything after
    # the scheme; a literal "@" anywhere else (e.g. a query value) must be %40.
    local authority="${DSN#*://}" ats
    ats="${authority//[^@]/}"
    if ((${#ats} > 1)); then
      die 'The DSN contains more than one "@"; percent-encode "@" in the password (and in any query value) as %40'
      return 1
    fi
    re='^([A-Za-z][A-Za-z0-9+.-]*://[^:/@]*):([^@]*)@(.*)$'
    if [[ "$DSN" =~ $re ]]; then
      pct_decode pw "${BASH_REMATCH[2]}"; found=1
      DSN="${BASH_REMATCH[1]}@${BASH_REMATCH[3]}"
    fi
    if [[ "$DSN" == *\?* ]]; then
      local base="${DSN%%\?*}" query="${DSN#*\?}" part kept=() joined
      local -a parts
      IFS='&' read -r -a parts <<< "$query"
      for part in "${parts[@]}"; do
        if [[ "$part" == password=* ]]; then
          pct_decode pw "${part#password=}"; found=1
        elif [[ -n "$part" ]]; then
          kept+=("$part")
        fi
      done
      DSN="$base"
      if ((${#kept[@]})); then
        joined="$(IFS='&'; printf '%s' "${kept[*]}")"
        DSN="$base?$joined"
      fi
    fi
  else
    local re_q re_u val
    re_q="(^|[[:space:]])password[[:space:]]*=[[:space:]]*'((\\\\.|[^'\\\\])*)'"
    # Unquoted values may contain backslash escapes (e.g. "ab\ cd") and quotes
    # after the first character, as in libpq; the first character is not a quote.
    re_u="(^|[[:space:]])password[[:space:]]*=[[:space:]]*((\\\\.|[^[:space:]\\\\'])(\\\\.|[^[:space:]\\\\])*)"
    while :; do
      if [[ "$DSN" =~ $re_q ]]; then
        val="${BASH_REMATCH[2]}"
        pg_unescape pw "$val"
      elif [[ "$DSN" =~ $re_u ]]; then
        pg_unescape pw "${BASH_REMATCH[2]}"
      else
        break
      fi
      found=1
      DSN="${DSN/"${BASH_REMATCH[0]}"/ }"
    done
  fi
  if ((found)); then
    PGPASSWORD="$pw"
    export PGPASSWORD
  fi
}

# ---- 실행 -----------------------------------------------------------------
if [[ "$MODE" == "local" ]]; then
  # 접속 정보 우선순위: 명령행 > --dsn/$PurpleSpider_PG_DSN > config.json
  if [[ -z "$DSN" && -z "$HOST$USER$DBNAME" ]]; then
    [[ -n "${PurpleSpider_PG_DSN:-}" ]] && DSN="$PurpleSpider_PG_DSN"
  fi
  if [[ -z "$DSN" && -z "$HOST$USER$DBNAME" ]]; then
    cfg="${CONFIG:-config.json}"
    if [[ -f "$cfg" ]]; then
      info "Reading the database settings from $cfg"
      apply_config_fields < <(read_config_json "$cfg")
    fi
  fi

  command -v psql >/dev/null 2>&1 || die "psql not found on this machine (install postgresql-client or use -m docker)"

  declare -a PSQL_ARGS=()
  if [[ -n "$DSN" ]]; then
    split_dsn_password
    # Fail closed: never hand psql a DSN that still looks like it carries a password.
    dsn_hostpart="${DSN#*://}"; dsn_ats="${dsn_hostpart//[^@]/}"
    if [[ "$DSN" =~ (^|[?\&[:space:]])password[[:space:]]*= ]] || [[ "$DSN" =~ ://[^/@]*:[^/@]*@ ]] || { [[ "$DSN" == *://* ]] && ((${#dsn_ats} > 1)); }; then
      die "Could not safely separate the password from the DSN; pass it with -W or the PGPASSWORD environment variable instead"
    fi
    target="$(redact_dsn "$DSN")"
    PSQL_ARGS=("$DSN")
  else
    [[ -n "$USER"   ]] || die "No database user (-U), and no valid config.json/DSN"
    [[ -n "$DBNAME" ]] || die "No database name (-d), and no valid config.json/DSN"
    HOST="${HOST:-127.0.0.1}"; PORT="${PORT:-5432}"; SSLMODE="${SSLMODE:-disable}"
    PSQL_ARGS=(-h "$HOST" -p "$PORT" -U "$USER" -d "$DBNAME")
    [[ -n "$SSLMODE" ]] && export PGSSLMODE="$SSLMODE"
    [[ -n "$DBPASS" ]] && export PGPASSWORD="$DBPASS"
    target="$USER@$HOST:$PORT/$DBNAME"
  fi

  info "Target database: $target"
  if [[ "$ASSUME_YES" -ne 1 ]]; then
    read -r -p "Reset the PurpleSpider password in this database? [y/N] " ans
    [[ "$ans" == "y" || "$ans" == "Y" ]] || die "Cancelled"
  fi

  if ! printf '%s\n' "$SQL" | psql "${PSQL_ARGS[@]}" -v ON_ERROR_STOP=1 -q >/dev/null; then
    die "Write failed. If the error is about missing pgcrypto or insufficient privileges, use a role that can create extensions, or run CREATE EXTENSION pgcrypto yourself first."
  fi

else
  # ---- docker ----
  command -v docker >/dev/null 2>&1 || die "docker not found"
  CONTAINER="${CONTAINER:-postgres}"

  # exec 방식 선택: docker compose exec(서비스명)를 우선하고, 아니면 docker exec(컨테이너명)
  if [[ -z "$EXEC_KIND" ]]; then
    if docker compose version >/dev/null 2>&1 && [[ -f docker-compose.yml ]]; then
      EXEC_KIND="compose"
    else
      EXEC_KIND="docker"
    fi
  fi

  # 컨테이너 안 psql 자격 증명: 명령행을 우선, 다음 .env 의 POSTGRES_*, 마지막으로 compose 기본값(PurpleSpider)
  if [[ -f .env ]]; then
    # shellcheck disable=SC1091
    set -a; . ./.env; set +a
  fi
  DUSER="${USER:-${POSTGRES_USER:-PurpleSpider}}"
  DNAME="${DBNAME:-${POSTGRES_DB:-PurpleSpider}}"
  [[ -n "$DBPASS" ]] && export PGPASSWORD="$DBPASS"
  [[ -z "${PGPASSWORD:-}" && -n "${POSTGRES_PASSWORD:-}" ]] && export PGPASSWORD="$POSTGRES_PASSWORD"

  info "Target: psql -U $DUSER -d $DNAME inside container $CONTAINER (exec=$EXEC_KIND)"
  if [[ "$ASSUME_YES" -ne 1 ]]; then
    read -r -p "Reset the PurpleSpider password in this container database? [y/N] " ans
    [[ "$ans" == "y" || "$ans" == "Y" ]] || die "Cancelled"
  fi

  # -e 는 이름만 주고 값은 주지 않습니다 → 현재 환경에서 상속하므로 비밀번호가 docker 명령 argv 에 나타나지 않습니다.
  declare -a EXEC_CMD
  if [[ "$EXEC_KIND" == "compose" ]]; then
    EXEC_CMD=(docker compose exec -T -e PurpleSpider_RESET_NEWPASS -e PGPASSWORD "$CONTAINER"
              psql -U "$DUSER" -d "$DNAME" -v ON_ERROR_STOP=1 -q)
  else
    EXEC_CMD=(docker exec -i -e PurpleSpider_RESET_NEWPASS -e PGPASSWORD "$CONTAINER"
              psql -U "$DUSER" -d "$DNAME" -v ON_ERROR_STOP=1 -q)
  fi

  if ! printf '%s\n' "$SQL" | "${EXEC_CMD[@]}" >/dev/null; then
    die "Write failed. Check the container name (-c), the database account (POSTGRES_* in .env) and the role's pgcrypto privileges."
  fi
fi

unset PurpleSpider_RESET_NEWPASS
echo "✓ The PurpleSpider admin password has been reset. Log in with the username PurpleSpider and the new password (no service restart needed)."
echo "  All existing login sessions (tokens) are invalidated within seconds. If you are recovering from a hijacked or leaked account, also review the custom tool, MCP, LLM and notification settings."
