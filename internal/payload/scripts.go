// internal/payload/scripts.go
//
// Финальная архитектура (AWG снаружи, xray внутри AWG туннеля):
//
// Single VPS:
//   AWG  bind:    0.0.0.0:RANDOM_PORT  (единственный открытый UDP порт)
//   xray inbound: SOCKS5 on 10.8.0.1:1080 (только внутри AWG туннеля)
//   xray outbound: freedom → Интернет
//
// Double VPS:
//   VPS1: AWG + xray (SOCKS5 → VLESS Reality → VPS2:443)
//   VPS2: xray (Reality inbound → freedom)
//
// Клиент Windows:
//   amneziawg.exe : WinTun #1, Peer endpoint = VPS1:AWGListenPort
//   tun2socks.exe : WinTun #2, SOCKS5 → 10.8.0.1:1080 (весь трафик)
//   либо системный прокси → 10.8.0.1:1080
package payload

import (
	"bytes"
	"fmt"
	"strings"
	"text/template"
)

// ── Типы ─────────────────────────────────────────────────────────────────────

type KeygenResult struct {
	XrayPrivKey      string
	XrayPubKey       string
	XrayUUID         string
	XrayShortID      string
	AWGServerPrivKey string
	AWGServerPubKey  string
	AWGClientPrivKey string
	AWGClientPubKey  string
}

func ParseKeygenOutput(output string) KeygenResult {
	r := KeygenResult{}
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if !strings.Contains(line, "=") {
			continue
		}
		parts := strings.SplitN(line, "=", 2)
		k, v := strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1])
		switch k {
		case "XRAY_PRIV_KEY":
			r.XrayPrivKey = v
		case "XRAY_PUB_KEY":
			r.XrayPubKey = v
		case "XRAY_UUID":
			r.XrayUUID = v
		case "XRAY_SHORT_ID":
			r.XrayShortID = v
		case "AWG_SERVER_PRIV":
			r.AWGServerPrivKey = v
		case "AWG_SERVER_PUB":
			r.AWGServerPubKey = v
		case "AWG_CLIENT_PRIV":
			r.AWGClientPrivKey = v
		case "AWG_CLIENT_PUB":
			r.AWGClientPubKey = v
		}
	}
	return r
}

type AWGJunkParams struct {
	Jc, Jmin, Jmax, S1, S2, H1, H2, H3, H4 int
}

var DefaultAWGJunk = AWGJunkParams{Jc: 4, Jmin: 50, Jmax: 1000, S1: 15, S2: 24, H1: 1, H2: 2, H3: 3, H4: 4}

// DeployParams — параметры для всех шаблонов деплоя.
type DeployParams struct {
	// AWG сервер (VPS1)
	AWGListenPort    string // UDP порт AWG наружу (рандом 40000-65000)
	AWGServerPrivKey string
	AWGServerPubKey  string
	AWGClientPrivKey string
	AWGClientPubKey  string
	AWGClientIP      string // 10.8.0.2
	AWGServerIP      string // 10.8.0.1
	MTU              int

	// AWG Junk obfuscation
	AWGJc, AWGJmin, AWGJmax int
	AWGS1, AWGS2            int
	AWGH1, AWGH2, AWGH3, AWGH4 int

	// Xray SOCKS5 внутри AWG туннеля
	XraySocksPort string // 1080

	// Xray Reality (Double Hop VPS1→VPS2)
	XrayRealityPort string // 443
	ServerName      string // домен маскировки
	XrayUUID        string
	XrayPrivKey     string
	XrayPubKey      string
	XrayShortID     string

	// Double Hop — зарезервировано, не используется
	IsDoubleHop bool

}

func render(src string, p DeployParams) (string, error) {
	t, err := template.New("").Funcs(template.FuncMap{
		"not": func(b bool) bool { return !b },
	}).Parse(src)
	if err != nil {
		return "", fmt.Errorf("template parse: %w", err)
	}
	var buf bytes.Buffer
	if err := t.Execute(&buf, p); err != nil {
		return "", fmt.Errorf("template execute: %w", err)
	}
	return buf.String(), nil
}

// ── KEYGEN ────────────────────────────────────────────────────────────────────

var keyGenScript = `#!/usr/bin/env bash
set -euo pipefail
echo "=== KEYGEN START ==="

# x25519 ключи для Reality — пробуем несколько способов
XRAY_PRIV=""; XRAY_PUB=""

# 1) нативный xray если есть
XRAY_BIN=""
for p in /opt/vanus/xray/xray /usr/local/bin/xray $(which xray 2>/dev/null || true); do
    [ -x "$p" ] && { XRAY_BIN="$p"; break; }
done
if [ -n "$XRAY_BIN" ]; then
    XRAY_KEYS=$("$XRAY_BIN" x25519 2>/dev/null || echo "")
    if echo "$XRAY_KEYS" | grep -q "Private key:"; then
        XRAY_PRIV=$(echo "$XRAY_KEYS" | grep "Private key:" | awk '{print $3}')
        XRAY_PUB=$(echo  "$XRAY_KEYS" | grep "Public key:"  | awk '{print $3}')
    fi
fi

# 2) docker xray контейнер если уже запущен
if [ -z "$XRAY_PRIV" ] && docker ps --format '{{.Names}}' 2>/dev/null | grep -q "^xray$"; then
    XRAY_KEYS=$(docker exec xray xray x25519 2>/dev/null || echo "")
    if echo "$XRAY_KEYS" | grep -q "Private key:"; then
        XRAY_PRIV=$(echo "$XRAY_KEYS" | grep "Private key:" | awk '{print $3}')
        XRAY_PUB=$(echo  "$XRAY_KEYS" | grep "Public key:"  | awk '{print $3}')
    fi
fi

# 3) docker run одноразово
if [ -z "$XRAY_PRIV" ] && command -v docker &>/dev/null; then
    XRAY_KEYS=$(docker run --rm teddysun/xray:latest xray x25519 2>/dev/null || echo "")
    if echo "$XRAY_KEYS" | grep -q "Private key:"; then
        XRAY_PRIV=$(echo "$XRAY_KEYS" | grep "Private key:" | awk '{print $3}')
        XRAY_PUB=$(echo  "$XRAY_KEYS" | grep "Public key:"  | awk '{print $3}')
    fi
fi

# 4) Python fallback — генерируем x25519 через cryptography
if [ -z "$XRAY_PRIV" ] && python3 -c "import cryptography" 2>/dev/null; then
    KEYS=$(python3 - <<'PYEOF'
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
import base64
k = X25519PrivateKey.generate()
# xray Reality требует base64url БЕЗ padding (RFC 4648 §5)
priv = base64.urlsafe_b64encode(k.private_bytes_raw()).decode().rstrip('=')
pub  = base64.urlsafe_b64encode(k.public_key().public_bytes_raw()).decode().rstrip('=')
print(f"Private key: {priv}")
print(f"Public key: {pub}")
PYEOF
    )
    if echo "$KEYS" | grep -q "Private key:"; then
        XRAY_PRIV=$(echo "$KEYS" | grep "Private key:" | awk '{print $3}')
        XRAY_PUB=$(echo  "$KEYS" | grep "Public key:"  | awk '{print $3}')
    fi
fi

# 5) последний resort — pip install + python
if [ -z "$XRAY_PRIV" ]; then
    pip3 install cryptography --quiet --break-system-packages 2>/dev/null || true
    KEYS=$(python3 - <<'PYEOF' 2>/dev/null || echo ""
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
import base64
k = X25519PrivateKey.generate()
priv = base64.urlsafe_b64encode(k.private_bytes_raw()).decode().rstrip('=')
pub  = base64.urlsafe_b64encode(k.public_key().public_bytes_raw()).decode().rstrip('=')
print(f"Private key: {priv}")
print(f"Public key: {pub}")
PYEOF
    )
    XRAY_PRIV=$(echo "$KEYS" | grep "Private key:" | awk '{print $3}' || echo "KEYGEN_FAILED")
    XRAY_PUB=$(echo  "$KEYS" | grep "Public key:"  | awk '{print $3}' || echo "KEYGEN_FAILED")
fi

XRAY_UUID=$(cat /proc/sys/kernel/random/uuid 2>/dev/null || uuidgen 2>/dev/null || openssl rand -hex 16 | sed 's/\(........\)\(....\)\(....\)\(....\)\(............\)/\1-\2-\3-\4-\5/')
XRAY_SHORT_ID=$(openssl rand -hex 8)

# AWG ключи
AWG_SERVER_PRIV=$(awg genkey)
AWG_SERVER_PUB=$(echo "$AWG_SERVER_PRIV" | awg pubkey)
AWG_CLIENT_PRIV=$(awg genkey)
AWG_CLIENT_PUB=$(echo "$AWG_CLIENT_PRIV" | awg pubkey)

echo "XRAY_PRIV_KEY=${XRAY_PRIV}"
echo "XRAY_PUB_KEY=${XRAY_PUB}"
echo "XRAY_UUID=${XRAY_UUID}"
echo "XRAY_SHORT_ID=${XRAY_SHORT_ID}"
echo "AWG_SERVER_PRIV=${AWG_SERVER_PRIV}"
echo "AWG_SERVER_PUB=${AWG_SERVER_PUB}"
echo "AWG_CLIENT_PRIV=${AWG_CLIENT_PRIV}"
echo "AWG_CLIENT_PUB=${AWG_CLIENT_PUB}"
echo "=== KEYGEN END ==="
`

// ── BASE SETUP ────────────────────────────────────────────────────────────────

var baseSetupScript = `#!/usr/bin/env bash
set -euo pipefail
log() { echo "[BASE] $*"; }
log "=== BASE SETUP START ==="
export DEBIAN_FRONTEND=noninteractive

apt-get update -qq
apt-get install -y -qq curl wget gnupg2 ca-certificates lsb-release \
    apt-transport-https software-properties-common ufw net-tools openssl

# Docker
if ! command -v docker &>/dev/null; then
    log "Installing Docker..."
    curl -fsSL https://get.docker.com | bash
fi
systemctl enable docker --now

# Docker Compose plugin (новый, встроен в docker)
if ! docker compose version &>/dev/null; then
    log "Installing docker compose plugin..."
    apt-get install -y -qq docker-compose-plugin || true
fi

# AmneziaWG (только VPS1)
if ! command -v awg &>/dev/null; then
    log "Installing AmneziaWG..."
    add-apt-repository -y ppa:amnezia/ppa 2>/dev/null || true
    apt-get update -qq
    apt-get install -y -qq amneziawg amneziawg-tools || true
fi

# IP форвардинг
echo "net.ipv4.ip_forward=1" > /etc/sysctl.d/99-vanus.conf
sysctl -p /etc/sysctl.d/99-vanus.conf

mkdir -p /opt/vanus/xray
log "=== BASE SETUP DONE ==="
`

// ── VPS1 DEPLOY ───────────────────────────────────────────────────────────────

var vps1DeployTmpl = `#!/usr/bin/env bash
set -euo pipefail
log() { echo "[VPS1] $*"; }
log "=== VPS1 DEPLOY START ==="

EXT_IFACE=$(ip route | grep default | awk '{print $5}' | head -1)
log "Interface: ${EXT_IFACE}"

# ── AmneziaWG ─────────────────────────────────────────────────────────────────
mkdir -p /etc/amnezia/amneziawg
cat > /etc/amnezia/amneziawg/amneziawg0.conf << 'AWG_EOF'
[Interface]
PrivateKey = {{.AWGServerPrivKey}}
Address = {{.AWGServerIP}}/24
ListenPort = {{.AWGListenPort}}
MTU = {{.MTU}}
Jc = {{.AWGJc}}
Jmin = {{.AWGJmin}}
Jmax = {{.AWGJmax}}
S1 = {{.AWGS1}}
S2 = {{.AWGS2}}
H1 = {{.AWGH1}}
H2 = {{.AWGH2}}
H3 = {{.AWGH3}}
H4 = {{.AWGH4}}
PostUp = iptables -A FORWARD -i amneziawg0 -j ACCEPT
PostUp = iptables -A FORWARD -o amneziawg0 -j ACCEPT
PostUp = iptables -t nat -A POSTROUTING -o EXT_IFACE_PLACEHOLDER -j MASQUERADE
PostDown = iptables -D FORWARD -i amneziawg0 -j ACCEPT
PostDown = iptables -D FORWARD -o amneziawg0 -j ACCEPT
PostDown = iptables -t nat -D POSTROUTING -o EXT_IFACE_PLACEHOLDER -j MASQUERADE

[Peer]
PublicKey = {{.AWGClientPubKey}}
AllowedIPs = {{.AWGClientIP}}/32
AWG_EOF

# Подставляем реальный интерфейс
sed -i "s/EXT_IFACE_PLACEHOLDER/${EXT_IFACE}/g" /etc/amnezia/amneziawg/amneziawg0.conf
chmod 600 /etc/amnezia/amneziawg/amneziawg0.conf

systemctl enable awg-quick@amneziawg0
systemctl restart awg-quick@amneziawg0
sleep 2
awg show amneziawg0
log "AWG up on port {{.AWGListenPort}}"

# ── Xray конфиг ───────────────────────────────────────────────────────────────
mkdir -p /opt/vanus/xray

python3 -c "
import json
cfg = {
  'log': {'loglevel': 'warning'},
  'inbounds': [{
    'tag': 'vless-in', 'listen': '0.0.0.0', 'port': {{.XrayRealityPort}},
    'protocol': 'vless',
    'settings': {'clients': [{'id': '{{.XrayUUID}}', 'flow': 'xtls-rprx-vision'}], 'decryption': 'none'},
    'streamSettings': {
      'network': 'tcp', 'security': 'reality',
      'realitySettings': {
        'show': False, 'dest': '{{.ServerName}}:443', 'xver': 0,
        'serverNames': ['{{.ServerName}}'],
        'privateKey': '{{.XrayPrivKey}}',
        'shortIds': ['{{.XrayShortID}}']
      }
    }
  }],
  'outbounds': [{'tag':'direct','protocol':'freedom'},{'tag':'block','protocol':'blackhole'}],
  'routing': {'domainStrategy': 'UseIP', 'rules': [
    {'type':'field','ip':['geoip:private'],'outboundTag':'block'},
    {'type':'field','network':'tcp,udp','outboundTag':'direct'}
  ]}
}
print(json.dumps(cfg, indent=2))
" > /opt/vanus/xray/config.json
python3 -c "import json; json.load(open('/opt/vanus/xray/config.json'))" && log "xray config.json valid" || { log "ERROR: invalid xray JSON"; exit 1; }

# ── Docker compose ─────────────────────────────────────────────────────────────
cat > /opt/vanus/docker-compose.yml << 'COMPOSE_EOF'
services:
  xray:
    image: teddysun/xray:latest
    container_name: xray
    restart: always
    network_mode: host
    volumes:
      - ./xray:/etc/xray
    cap_add: [NET_ADMIN]
COMPOSE_EOF

cd /opt/vanus
docker compose down --remove-orphans 2>/dev/null || true
docker compose pull -q
docker compose up -d
sleep 3
docker ps | grep xray || true

ufw allow {{.AWGListenPort}}/udp
ufw allow {{.XrayRealityPort}}/tcp
ufw allow 22/tcp
ufw --force enable
log "UFW: SSH + {{.AWGListenPort}}/udp + {{.XrayRealityPort}}/tcp"
log "=== VPS1 DEPLOY DONE ==="
`

// ── VERIFY ────────────────────────────────────────────────────────────────────

var verifyTmpl = `#!/usr/bin/env bash
echo "=== VERIFY ==="
echo "--- AWG ---"
awg show amneziawg0 2>/dev/null || echo "AWG: not running"
echo "--- Docker ---"
docker ps 2>/dev/null || echo "Docker: not running"
echo "--- Ports ---"
ss -tulnp | grep -E ":{{.AWGListenPort}}|:{{.XrayRealityPort}}|:443" || true
echo "--- Xray logs ---"
docker logs xray --tail=15 2>/dev/null || true
echo "=== VERIFY DONE ==="
`

// ── QUICK OPS ─────────────────────────────────────────────────────────────────


var updateDomainTmpl = `#!/usr/bin/env bash
set -euo pipefail
log() { echo "[DOMAIN-UPDATE] $*"; }
cd /opt/vanus

# xray конфиг — Reality dest = ServerName
python3 -c "
import json, sys
cfg = {
  'log': {'loglevel': 'warning'},
  'inbounds': [{
    'tag': 'vless-in', 'listen': '0.0.0.0', 'port': {{.XrayRealityPort}},
    'protocol': 'vless',
    'settings': {'clients': [{'id': '{{.XrayUUID}}', 'flow': 'xtls-rprx-vision'}], 'decryption': 'none'},
    'streamSettings': {
      'network': 'tcp', 'security': 'reality',
      'realitySettings': {
        'show': False, 'dest': '{{.ServerName}}:443', 'xver': 0,
        'serverNames': ['{{.ServerName}}'],
        'privateKey': '{{.XrayPrivKey}}',
        'shortIds': ['{{.XrayShortID}}']
      }
    }
  }],
  'outbounds': [{'tag':'direct','protocol':'freedom'},{'tag':'block','protocol':'blackhole'}],
  'routing': {'domainStrategy': 'UseIP', 'rules': [
    {'type':'field','ip':['geoip:private'],'outboundTag':'block'},
    {'type':'field','network':'tcp,udp','outboundTag':'direct'}
  ]}
}
print(json.dumps(cfg, indent=2))
" > xray/config.json
python3 -c "import json; json.load(open('xray/config.json'))" && log "config.json valid" || { log "ERROR: invalid JSON"; cat xray/config.json; exit 1; }
docker restart xray
sleep 3
docker ps | grep xray || true
log "Domain updated → xray:{{.XrayRealityPort}} (Reality dest={{.ServerName}})"
`

var updateAWGKeysTmpl = `#!/usr/bin/env bash
set -euo pipefail
log() { echo "[AWG-KEYS] $*"; }
EXT_IFACE=$(ip route | grep default | awk '{print $5}' | head -1)
SPRIV=$(awg genkey)
CPRIV=$(awg genkey)
SPUB=$(echo "$SPRIV" | awg pubkey)
CPUB=$(echo "$CPRIV" | awg pubkey)

cat > /etc/amnezia/amneziawg/amneziawg0.conf << AWG_EOF
[Interface]
PrivateKey = ${SPRIV}
Address = {{.AWGServerIP}}/24
ListenPort = {{.AWGListenPort}}
MTU = {{.MTU}}
Jc = {{.AWGJc}}
Jmin = {{.AWGJmin}}
Jmax = {{.AWGJmax}}
S1 = {{.AWGS1}}
S2 = {{.AWGS2}}
H1 = {{.AWGH1}}
H2 = {{.AWGH2}}
H3 = {{.AWGH3}}
H4 = {{.AWGH4}}
PostUp = iptables -A FORWARD -i amneziawg0 -j ACCEPT
PostUp = iptables -A FORWARD -o amneziawg0 -j ACCEPT
PostUp = iptables -t nat -A POSTROUTING -o ${EXT_IFACE} -j MASQUERADE
PostDown = iptables -D FORWARD -i amneziawg0 -j ACCEPT
PostDown = iptables -D FORWARD -o amneziawg0 -j ACCEPT
PostDown = iptables -t nat -D POSTROUTING -o ${EXT_IFACE} -j MASQUERADE

[Peer]
PublicKey = ${CPUB}
AllowedIPs = {{.AWGClientIP}}/32
AWG_EOF
chmod 600 /etc/amnezia/amneziawg/amneziawg0.conf
systemctl restart awg-quick@amneziawg0
sleep 2
awg show amneziawg0
echo "AWG_SERVER_PRIV=${SPRIV}"
echo "AWG_SERVER_PUB=${SPUB}"
echo "AWG_CLIENT_PRIV=${CPRIV}"
echo "AWG_CLIENT_PUB=${CPUB}"
log "Done"
`

var updateAWGJunkTmpl = `#!/usr/bin/env bash
set -euo pipefail
log() { echo "[AWG-JUNK] $*"; }
EXT_IFACE=$(ip route | grep default | awk '{print $5}' | head -1)
SPRIV=$(grep '^PrivateKey' /etc/amnezia/amneziawg/amneziawg0.conf | awk '{print $3}')
CPUB=$(grep -A5 '^\[Peer\]' /etc/amnezia/amneziawg/amneziawg0.conf | grep '^PublicKey' | awk '{print $3}')
[ -z "$SPRIV" ] && { echo "ERROR: no PrivateKey in config"; exit 1; }
[ -z "$CPUB"  ] && { echo "ERROR: no Peer PublicKey in config"; exit 1; }

cat > /etc/amnezia/amneziawg/amneziawg0.conf << AWG_EOF
[Interface]
PrivateKey = ${SPRIV}
Address = {{.AWGServerIP}}/24
ListenPort = {{.AWGListenPort}}
MTU = {{.MTU}}
Jc = {{.AWGJc}}
Jmin = {{.AWGJmin}}
Jmax = {{.AWGJmax}}
S1 = {{.AWGS1}}
S2 = {{.AWGS2}}
H1 = {{.AWGH1}}
H2 = {{.AWGH2}}
H3 = {{.AWGH3}}
H4 = {{.AWGH4}}
PostUp = iptables -A FORWARD -i amneziawg0 -j ACCEPT
PostUp = iptables -A FORWARD -o amneziawg0 -j ACCEPT
PostUp = iptables -t nat -A POSTROUTING -o ${EXT_IFACE} -j MASQUERADE
PostDown = iptables -D FORWARD -i amneziawg0 -j ACCEPT
PostDown = iptables -D FORWARD -o amneziawg0 -j ACCEPT
PostDown = iptables -t nat -D POSTROUTING -o ${EXT_IFACE} -j MASQUERADE

[Peer]
PublicKey = ${CPUB}
AllowedIPs = {{.AWGClientIP}}/32
AWG_EOF
chmod 600 /etc/amnezia/amneziawg/amneziawg0.conf
systemctl restart awg-quick@amneziawg0
sleep 2
awg show amneziawg0
log "Junk params updated"
`

// ── Клиентские конфиги ────────────────────────────────────────────────────────

// GenerateClientAWGConfig — конфиг amneziawg для Windows клиента.
// Endpoint = VPS_IP:AWGListenPort напрямую (без xray посредника на клиенте).
func GenerateClientAWGConfig(
	clientPrivKey, serverPubKey, clientIP, vpsIP, awgPort string,
	mtu int, junk AWGJunkParams,
) string {
	return fmt.Sprintf(`[Interface]
PrivateKey = %s
Address = %s/24
MTU = %d
Jc = %d
Jmin = %d
Jmax = %d
S1 = %d
S2 = %d
H1 = %d
H2 = %d
H3 = %d
H4 = %d

[Peer]
PublicKey = %s
Endpoint = %s:%s
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 25
`,
		clientPrivKey, clientIP, mtu,
		junk.Jc, junk.Jmin, junk.Jmax,
		junk.S1, junk.S2,
		junk.H1, junk.H2, junk.H3, junk.H4,
		serverPubKey, vpsIP, awgPort,
	)
}

// GenerateXrayClientConfig — config.json для xray.exe клиента на Windows.
// xray подключается к Reality серверу через AWG туннель (serverIP = 10.8.0.1)
// и поднимает локальный SOCKS5 на 127.0.0.1:localSocksPort.
func GenerateXrayClientConfig(
	serverIP, realityPort, uuid, pubKey, shortID, serverName, localSocksPort string,
) string {
	if realityPort == "" { realityPort = "443" }
	if localSocksPort == "" { localSocksPort = "1080" }
	if serverName == "" { serverName = "www.microsoft.com" }
	return fmt.Sprintf(`{
  "log": {"loglevel": "warning"},
  "inbounds": [{
    "tag": "socks-in",
    "listen": "127.0.0.1",
    "port": %s,
    "protocol": "socks",
    "settings": {"auth": "noauth", "udp": true},
    "sniffing": {"enabled": true, "destOverride": ["http", "tls", "quic"]}
  }],
  "outbounds": [{
    "tag": "proxy",
    "protocol": "vless",
    "settings": {
      "vnext": [{
        "address": "%s",
        "port": %s,
        "users": [{"id": "%s", "flow": "xtls-rprx-vision", "encryption": "none"}]
      }]
    },
    "streamSettings": {
      "network": "tcp",
      "security": "reality",
      "realitySettings": {
        "serverName": "%s",
        "publicKey": "%s",
        "shortId": "%s",
        "fingerprint": "chrome"
      }
    }
  },
  {"tag": "direct", "protocol": "freedom"},
  {"tag": "block",  "protocol": "blackhole"}
  ],
  "routing": {
    "domainStrategy": "UseIPv4",
    "rules": [
      {"type": "field", "network": "tcp,udp", "outboundTag": "proxy"}
    ]
  }
}`, localSocksPort, serverIP, realityPort, uuid, serverName, pubKey, shortID)
}

// ── Public API ────────────────────────────────────────────────────────────────

func KeyGen() string                              { return keyGenScript }
func BaseSetup(p DeployParams) (string, error)    { return baseSetupScript, nil }
func VPS1Deploy(p DeployParams) (string, error)   { return render(vps1DeployTmpl, p) }
func VerifyDeploy(p DeployParams) (string, error) { return render(verifyTmpl, p) }
func UpdateDomain(p DeployParams) (string, error) { return render(updateDomainTmpl, p) }
func UpdateAWGKeys(p DeployParams) (string, error){ return render(updateAWGKeysTmpl, p) }
func UpdateAWGJunk(p DeployParams) (string, error){ return render(updateAWGJunkTmpl, p) }
func DnsmasqSetup(p DeployParams) (string, error)  { return render(dnsmasqSetupTmpl, p) }
func Fail2banSetup(p DeployParams) (string, error) { return render(fail2banSetupTmpl, p) }

// UserParams — параметры для операций с дополнительными пользователями.
type UserParams struct {
	ClientPubKey string
	ClientIP     string
	XrayUUID     string
}

func renderUser(src string, p UserParams) (string, error) {
	t, err := template.New("").Parse(src)
	if err != nil {
		return "", fmt.Errorf("template parse: %w", err)
	}
	var buf bytes.Buffer
	if err := t.Execute(&buf, p); err != nil {
		return "", fmt.Errorf("template execute: %w", err)
	}
	return buf.String(), nil
}

func AddUserScript(p UserParams) (string, error)    { return renderUser(addUserTmpl, p) }
func RemoveUserScript(p UserParams) (string, error) { return renderUser(removeUserTmpl, p) }

// ── ADD USER ─────────────────────────────────────────────────────────────────

var addUserTmpl = `#!/usr/bin/env bash
set -euo pipefail
echo "=== ADD USER START ==="
AWG_CONF="/etc/amnezia/amneziawg/amneziawg0.conf"

# 1. Добавляем пира в живой AWG
awg set amneziawg0 peer "{{.ClientPubKey}}" allowed-ips "{{.ClientIP}}/32"
echo "AWG peer added (live)"

# 2. Дописываем в persistent конфиг
printf '\n[Peer]\nPublicKey = %s\nAllowedIPs = %s/32\n' "{{.ClientPubKey}}" "{{.ClientIP}}" >> "$AWG_CONF"
echo "AWG peer added (config)"

# 3. Добавляем UUID в xray config
python3 -c "
import json
cfg = json.load(open('/opt/vanus/xray/config.json'))
for inb in cfg.get('inbounds', []):
    if inb.get('protocol') == 'vless':
        inb['settings']['clients'].append({'id': '{{.XrayUUID}}', 'flow': 'xtls-rprx-vision'})
        break
json.dump(cfg, open('/opt/vanus/xray/config.json', 'w'), indent=2)
print('xray UUID added')
"

# 4. Перезапускаем xray
cd /opt/vanus && docker compose restart xray
sleep 2
echo "=== ADD USER DONE ==="
`

// ── REMOVE USER ──────────────────────────────────────────────────────────────

var removeUserTmpl = `#!/usr/bin/env bash
set -euo pipefail
echo "=== REMOVE USER START ==="
AWG_CONF="/etc/amnezia/amneziawg/amneziawg0.conf"

# 1. Удаляем пира из живого AWG
awg set amneziawg0 peer "{{.ClientPubKey}}" remove 2>/dev/null \
    && echo "AWG peer removed (live)" \
    || echo "peer not in live config (ok)"

# 2. Удаляем блок [Peer] из конфига через python3
python3 - << 'PYEOF'
conf_path = '/etc/amnezia/amneziawg/amneziawg0.conf'
target_pub = '{{.ClientPubKey}}'
with open(conf_path) as f:
    lines = f.readlines()
out = []
i = 0
while i < len(lines):
    line = lines[i]
    if line.strip() == '[Peer]':
        j = i + 1
        found = False
        while j < len(lines) and not lines[j].strip().startswith('['):
            if target_pub in lines[j]:
                found = True
            j += 1
        if found:
            i = j
            print('AWG peer block removed from config')
            continue
    out.append(line)
    i += 1
with open(conf_path, 'w') as f:
    f.writelines(out)
PYEOF

# 3. Удаляем UUID из xray config
python3 -c "
import json
cfg = json.load(open('/opt/vanus/xray/config.json'))
for inb in cfg.get('inbounds', []):
    if inb.get('protocol') == 'vless':
        before = len(inb['settings']['clients'])
        inb['settings']['clients'] = [c for c in inb['settings']['clients'] if c.get('id') != '{{.XrayUUID}}']
        print('xray: removed', before - len(inb['settings']['clients']), 'UUID(s)')
        break
json.dump(cfg, open('/opt/vanus/xray/config.json', 'w'), indent=2)
"

# 4. Перезапускаем xray
cd /opt/vanus && docker compose restart xray
sleep 2
echo "=== REMOVE USER DONE ==="
`

// ── DNSMASQ SETUP ─────────────────────────────────────────────────────────────

var dnsmasqSetupTmpl = `#!/usr/bin/env bash
set -euo pipefail
log() { echo "[DNS] $*"; }
log "=== DNSMASQ SETUP START ==="
export DEBIAN_FRONTEND=noninteractive

AWG_IP="{{.AWGServerIP}}"
# Подсеть из IP (10.8.0.1 → 10.8.0.0/24)
AWG_SUBNET="$(echo "$AWG_IP" | sed 's/\.[0-9]*$/.0\/24/')"

log "AWG IP: $AWG_IP, подсеть: $AWG_SUBNET"

# Устанавливаем dnsmasq
apt-get install -y -qq dnsmasq
log "dnsmasq установлен"

# Останавливаем для конфигурации
systemctl stop dnsmasq 2>/dev/null || true

# Конфиг — слушаем только на AWG IP, bind-interfaces предотвращает конфликт с systemd-resolved
cat > /etc/dnsmasq.d/vanus.conf <<EOF
# Vanus Scrutator — DNS через AWG туннель
listen-address=${AWG_IP}
bind-interfaces
port=53
no-resolv
server=8.8.8.8
server=1.1.1.1
cache-size=512
EOF

log "Конфиг записан в /etc/dnsmasq.d/vanus.conf"

systemctl enable dnsmasq
systemctl restart dnsmasq
sleep 1

if systemctl is-active --quiet dnsmasq; then
    log "dnsmasq активен ✓"
else
    log "ОШИБКА: dnsmasq не запустился"
    systemctl status dnsmasq --no-pager || true
    exit 1
fi

# UFW: DNS от AWG клиентов
ufw allow from "$AWG_SUBNET" to any port 53 proto udp comment "Vanus DNS (AWG clients)" 2>/dev/null || true
log "UFW 53/udp → $AWG_SUBNET ✓"

log "=== DNSMASQ SETUP DONE ==="
`

// ── FAIL2BAN SETUP ────────────────────────────────────────────────────────────

var fail2banSetupTmpl = `#!/usr/bin/env bash
set -euo pipefail
log() { echo "[F2B] $*"; }
log "=== FAIL2BAN SETUP START ==="
export DEBIAN_FRONTEND=noninteractive

apt-get install -y -qq fail2ban
log "fail2ban установлен"

# Локальный конфиг — защита SSH (override jail.conf)
cat > /etc/fail2ban/jail.d/vanus.conf <<'EOF'
[sshd]
enabled  = true
port     = ssh
maxretry = 5
findtime = 600
bantime  = 3600
EOF

systemctl enable fail2ban
systemctl restart fail2ban
sleep 1

if systemctl is-active --quiet fail2ban; then
    log "fail2ban активен ✓"
else
    log "ОШИБКА: fail2ban не запустился"
    systemctl status fail2ban --no-pager || true
    exit 1
fi

log "=== FAIL2BAN SETUP DONE ==="
`
