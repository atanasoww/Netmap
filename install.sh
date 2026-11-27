#!/usr/bin/env bash
# NetMap — инсталация / обновяване с една команда:
#   curl -fsSL https://raw.githubusercontent.com/atanasoww/netmap/main/install.sh | sudo bash
# Настройки (по желание): NETMAP_DIR=/opt/netmap  NETMAP_PORT=8088  NETMAP_IMAGE=ghcr.io/atanasoww/netmap:latest
set -euo pipefail

RAW="${NETMAP_RAW:-https://raw.githubusercontent.com/atanasoww/netmap/main}"
IMAGE="${NETMAP_IMAGE:-ghcr.io/atanasoww/netmap:latest}"
DIR="${NETMAP_DIR:-/opt/netmap}"
PORT="${NETMAP_PORT:-8088}"

say()  { printf '\033[1;34m▶\033[0m %s\n' "$*"; }
ok()   { printf '\033[1;32m✔\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m⚠\033[0m %s\n' "$*"; }
die()  { printf '\033[1;31m✖\033[0m %s\n' "$*" >&2; exit 1; }

[ "$(uname -s)" = "Linux" ] || die "NetMap се инсталира на Linux (Raspberry Pi, стар лаптоп, VM, NAS с Docker)."
[ "$(id -u)" -eq 0 ] || die "Пусни с sudo:  curl -fsSL $RAW/install.sh | sudo bash"
command -v curl >/dev/null || { apt-get update -qq && apt-get install -y -qq curl; } || die "Липсва curl"

# 1. Docker -------------------------------------------------------------------------------------------
if ! command -v docker >/dev/null 2>&1; then
  say "Инсталирам Docker (официалния скрипт get.docker.com)…"
  curl -fsSL https://get.docker.com | sh
fi
systemctl enable --now docker >/dev/null 2>&1 || true
docker compose version >/dev/null 2>&1 || die "Липсва 'docker compose'. Инсталирай docker-compose-plugin и пусни скрипта пак."
if docker info 2>/dev/null | grep -qi "docker desktop"; then
  warn "Docker Desktop изолира мрежата — NetMap няма да вижда устройствата. Ползвай Docker Engine на Linux."
fi
ok "Docker $(docker version --format '{{.Server.Version}}' 2>/dev/null)"

# 2. Files --------------------------------------------------------------------------------------------
mkdir -p "$DIR/data"
cd "$DIR"
if ss -ltn 2>/dev/null | grep -q ":$PORT " && ! docker ps --format '{{.Names}}' | grep -qx netmap; then
  die "Порт $PORT е зает. Избери друг:  curl -fsSL $RAW/install.sh | sudo NETMAP_PORT=8099 bash"
fi
cat > docker-compose.yml <<YAML
services:
  netmap:
    image: $IMAGE
    container_name: netmap
    network_mode: host
    cap_add: [NET_RAW, NET_ADMIN]
    environment:
      - NETMAP_PORT=$PORT
      - TZ=$(cat /etc/timezone 2>/dev/null || echo Europe/Sofia)
    volumes:
      - ./data:/app/data
    restart: unless-stopped
YAML
ok "Папка: $DIR  (картата и настройките са в $DIR/data)"

# 3. Start --------------------------------------------------------------------------------------------
say "Изтеглям образа $IMAGE…"
docker compose pull -q
docker compose up -d --remove-orphans
docker image prune -f >/dev/null 2>&1 || true

say "Изчаквам NetMap да тръгне…"
for _ in $(seq 1 40); do
  curl -fs "http://127.0.0.1:$PORT/healthz" >/dev/null 2>&1 && break
  sleep 1
done
curl -fs "http://127.0.0.1:$PORT/healthz" >/dev/null 2>&1 || { docker logs --tail 30 netmap; die "NetMap не отговаря — виж лога по-горе."; }

IP=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src"){print $(i+1); exit}}')
IP=${IP:-$(hostname -I | awk '{print $1}')}
echo
ok "NetMap работи!  Отвори:  http://$IP:$PORT"
echo "   При първото отваряне ще те попита за парола, мрежи и (по желание) суичове/Proxmox."
echo
echo "   Обновяване:    същата команда отново"
echo "   Лог:           docker logs -f netmap"
echo "   Спиране:       cd $DIR && docker compose down"
echo "   Премахване:    cd $DIR && docker compose down && rm -rf $DIR"
