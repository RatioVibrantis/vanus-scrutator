// internal/deploy/orchestrator.go
package deploy

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
	mathrand "math/rand"
	"strconv"
	"time"

	"golang.org/x/crypto/curve25519"

	"github.com/yourorg/vanus-scrutator/internal/logger"
	"github.com/yourorg/vanus-scrutator/internal/payload"
	"github.com/yourorg/vanus-scrutator/internal/profile"
	"github.com/yourorg/vanus-scrutator/internal/ssh"
)

// QuickOp — тип быстрой операции на сервере.
type QuickOp int

const (
	QuickOpDomain  QuickOp = iota // применить новый домен
	QuickOpAWGKeys                // пересоздать AWG ключи
	QuickOpAWGJunk                // обновить junk параметры
)

// Deploy выполняет полный деплой на VPS1 (и VPS2 если double hop).
// Возвращает обновлённый профиль с сгенерированными ключами и конфигами.
func Deploy(p *profile.Profile, logFn func(string)) (*profile.Profile, error) {
	result := p.Clone()

	// Рандомный порт AWG если не задан
	if result.AWGListenPort == "" {
		result.AWGListenPort = randomPort(40000, 65000)
	}

	// Дефолты
	if result.AWGServerIP == ""    { result.AWGServerIP = "10.8.0.1" }
	if result.AWGClientIP == ""    { result.AWGClientIP = "10.8.0.2" }
	if result.XraySocksPort == ""  { result.XraySocksPort = "1080" }
	if result.XrayRealityPort == "" { result.XrayRealityPort = "443" }
	if result.MTU == 0             { result.MTU = 1380 }
	if result.ActiveDomain == "" && len(result.Domains) > 0 {
		result.ActiveDomain = result.Domains[0]
	}
	if result.ActiveDomain == "" { result.ActiveDomain = "www.microsoft.com" }

	step := 0
	log := func(format string, args ...interface{}) {
		msg := fmt.Sprintf(format, args...)
		logger.Logf("[Deploy] %s", msg)
		if logFn != nil { logFn(msg) }
	}
	section := func(title string) {
		step++
		msg := fmt.Sprintf("── [%d] %s", step, title)
		logger.Logf("[Deploy] %s", msg)
		if logFn != nil { logFn(msg) }
	}
	runScript := func(c *ssh.Client, label, script string) (string, error) {
		log("  → запуск: %s", label)
		logger.Debugf("[Deploy][SCRIPT:%s] <<<\n%s\n>>>", label, script)
		out, err := c.RunScript(script, func(line string) {
			logger.Debugf("[Deploy][%s] %s", label, line)
			if logFn != nil { logFn("    " + line) }
		})
		if err != nil {
			log("  ✗ ОШИБКА в %s: %v", label, err)
			logger.Debugf("[Deploy][%s] STDOUT/STDERR:\n%s", label, out)
		} else {
			log("  ✓ %s завершён", label)
		}
		return out, err
	}

	log("══════════════════════════════════")
	log("Конфигурация деплоя:")
	log("  VPS:            %s:%s", result.S1Host, result.S1Port)
	log("  AWG порт:       %s", result.AWGListenPort)
	log("  AWG client IP:  %s", result.AWGClientIP)
	log("  AWG server IP:  %s", result.AWGServerIP)
	log("  SOCKS5 порт:    %s", result.XraySocksPort)
	log("  MTU:            %d", result.MTU)
	log("  Домен:          %s", result.ActiveDomain)
	log("══════════════════════════════════")

	// ── VPS SSH ───────────────────────────────────────────────────────────────
	section("Подключение к VPS")
	log("  SSH %s@%s:%s ...", result.S1User, result.S1Host, result.S1Port)
	c1, err := ssh.Dial(result.S1Host, result.S1Port, result.S1User, result.S1Password)
	if err != nil {
		log("  ✗ SSH ошибка: %v", err)
		return nil, fmt.Errorf("VPS SSH: %w", err)
	}
	defer c1.Close()
	log("  ✓ соединение установлено")

	// Base setup
	section("Установка базовых пакетов")
	baseScript, _ := payload.BaseSetup(payload.DeployParams{})
	if out, err := runScript(c1, "base-setup", baseScript); err != nil {
		return nil, fmt.Errorf("base setup: %w\nOutput: %s", err, out)
	}

	// Keygen — AWG ключи + xray x25519 + UUID
	section("Генерация ключей")
	keyOut, err := runScript(c1, "keygen", payload.KeyGen())
	if err != nil {
		return nil, fmt.Errorf("keygen: %w\nOutput: %s", err, keyOut)
	}
	keys := payload.ParseKeygenOutput(keyOut)
	result.AWGServerPrivKey = keys.AWGServerPrivKey
	result.AWGServerPubKey  = keys.AWGServerPubKey
	result.AWGClientPrivKey = keys.AWGClientPrivKey
	result.AWGClientPubKey  = keys.AWGClientPubKey
	result.XrayUUID         = keys.XrayUUID
	result.XrayShortID      = keys.XrayShortID
	if keys.XrayPrivKey == "" || keys.XrayPrivKey == "NOT_NEEDED" || keys.XrayPrivKey == "KEYGEN_FAILED" {
		return nil, fmt.Errorf("не удалось сгенерировать x25519 ключи Reality\nOutput: %s", keyOut)
	}
	result.XrayPrivKey = keys.XrayPrivKey
	result.XrayPubKey  = keys.XrayPubKey
	log("  AWG server pub: %s...", shortKey(result.AWGServerPubKey))
	log("  AWG client pub: %s...", shortKey(result.AWGClientPubKey))
	log("  xray pub:  %s...", shortKey(result.XrayPubKey))
	log("  xray uuid: %s...", shortKey(result.XrayUUID))

	// ── Deploy VPS1 ───────────────────────────────────────────────────────────
	section("Деплой AWG + xray на VPS")
	vps1Params := buildParams(result)
	vps1Script, err := payload.VPS1Deploy(vps1Params)
	if err != nil {
		return nil, fmt.Errorf("VPS script render: %w", err)
	}
	if out, err := runScript(c1, "deploy-vps", vps1Script); err != nil {
		return nil, fmt.Errorf("VPS deploy: %w\nOutput: %s", err, out)
	}
	log("  ✓ VPS деплой завершён")

	// dnsmasq — после деплоя AWG: интерфейс с 10.8.0.1 уже существует на сервере
	section("Установка dnsmasq (DNS через AWG туннель)")
	dnsScript, err := payload.DnsmasqSetup(vps1Params)
	if err != nil {
		return nil, fmt.Errorf("dnsmasq script render: %w", err)
	}
	if out, err := runScript(c1, "dnsmasq-setup", dnsScript); err != nil {
		log("  ⚠ dnsmasq setup (non-fatal): %v", err)
		logger.Debugf("[Deploy] dnsmasq setup output:\n%s", out)
	}

	section("Установка fail2ban (защита SSH)")
	f2bScript, err := payload.Fail2banSetup(vps1Params)
	if err != nil {
		return nil, fmt.Errorf("fail2ban script render: %w", err)
	}
	if out, err := runScript(c1, "fail2ban-setup", f2bScript); err != nil {
		log("  ⚠ fail2ban setup (non-fatal): %v", err)
		logger.Debugf("[Deploy] fail2ban setup output:\n%s", out)
	}

	section("Проверка сервисов на VPS")
	verifyScript, _ := payload.VerifyDeploy(vps1Params)
	verifyOut, _ := runScript(c1, "verify-vps", verifyScript)
	log("Результат проверки:\n%s", verifyOut)

	// ── Клиентский AWG конфиг ─────────────────────────────────────────────────
	section("Генерация клиентского AWG конфига")
	junk := payload.AWGJunkParams{
		Jc: result.AWGJc, Jmin: result.AWGJmin, Jmax: result.AWGJmax,
		S1: result.AWGS1, S2: result.AWGS2,
		H1: result.AWGH1, H2: result.AWGH2, H3: result.AWGH3, H4: result.AWGH4,
	}
	if junk.Jc == 0 {
		junk = payload.DefaultAWGJunk
		result.AWGJc = junk.Jc; result.AWGJmin = junk.Jmin; result.AWGJmax = junk.Jmax
		result.AWGS1 = junk.S1; result.AWGS2 = junk.S2
		result.AWGH1 = junk.H1; result.AWGH2 = junk.H2; result.AWGH3 = junk.H3; result.AWGH4 = junk.H4
	}
	result.ClientAWGConfig = payload.GenerateClientAWGConfig(
		result.AWGClientPrivKey,
		result.AWGServerPubKey,
		result.AWGClientIP,
		result.S1Host,
		result.AWGListenPort,
		result.MTU,
		junk,
	)
	log("  Клиентский конфиг AWG сгенерирован")
	logger.Logf("[Deploy] Client AWG config:\n%s", result.ClientAWGConfig)

	// Генерируем xray client config.json
	// xray клиент подключается к серверу Reality через AWG туннель (10.8.0.1)
	// и поднимает локальный SOCKS5 на 127.0.0.1:XraySocksPort
	result.XrayClientCfg = payload.GenerateXrayClientConfig(
		result.AWGServerIP,        // 10.8.0.1 — адрес xray сервера внутри AWG
		result.XrayRealityPort,    // порт Reality на сервере
		result.XrayUUID,           // UUID
		result.XrayPubKey,         // публичный ключ Reality
		result.XrayShortID,        // ShortID
		result.ActiveDomain,       // serverName (маскировочный домен)
		result.XraySocksPort,      // локальный SOCKS5 порт (1080)
	)
	log("  Клиентский конфиг xray сгенерирован")

	now := time.Now()
	result.DeployedAt = &now
	result.DeployOK = true

	log(fmt.Sprintf("✓ Деплой завершён. AWG порт: %s, SOCKS5: %s:1080",
		result.AWGListenPort, result.AWGServerIP))

	return result, nil
}

// QuickUpdate выполняет быструю операцию на уже задеплоенном сервере.
// Возвращает обновлённый XrayClientCfg если он изменился (QuickOpDomain).
func QuickUpdate(p *profile.Profile, op QuickOp, logFn func(string)) (string, error) {
	log := func(format string, args ...interface{}) {
		msg := fmt.Sprintf(format, args...)
		logger.Logf("[QuickOp] %s", msg)
		if logFn != nil { logFn(msg) }
	}

	opName := map[QuickOp]string{
		QuickOpDomain:  "UpdateDomain",
		QuickOpAWGKeys: "UpdateAWGKeys",
		QuickOpAWGJunk: "UpdateAWGJunk",
	}[op]

	log("── QuickOp: %s на %s:%s", opName, p.S1Host, p.S1Port)

	c1, err := ssh.Dial(p.S1Host, p.S1Port, p.S1User, p.S1Password)
	if err != nil {
		log("✗ SSH: %v", err)
		return "", fmt.Errorf("VPS1 SSH: %w", err)
	}
	defer c1.Close()
	log("  ✓ SSH соединение установлено")

	params := buildParams(p)

	var script string
	var scriptErr error

	switch op {
	case QuickOpDomain:
		script, scriptErr = payload.UpdateDomain(params)
		log("  Домен: %s", p.ActiveDomain)
	case QuickOpAWGKeys:
		script, scriptErr = payload.UpdateAWGKeys(params)
	case QuickOpAWGJunk:
		script, scriptErr = payload.UpdateAWGJunk(params)
		log("  Junk: Jc=%d Jmin=%d Jmax=%d S1=%d S2=%d", p.AWGJc, p.AWGJmin, p.AWGJmax, p.AWGS1, p.AWGS2)
	default:
		return "", fmt.Errorf("unknown op: %d", op)
	}

	if scriptErr != nil {
		return "", fmt.Errorf("render script: %w", scriptErr)
	}

	logger.Debugf("[QuickOp][SCRIPT:%s] <<<\n%s\n>>>", opName, script)

	out, err := c1.RunScript(script, func(line string) {
		logger.Debugf("[QuickOp][%s] %s", opName, line)
		if logFn != nil { logFn("    " + line) }
	})
	if err != nil {
		log("✗ Ошибка: %v", err)
		logger.Debugf("[QuickOp] Output on error:\n%s", out)
		return "", fmt.Errorf("op failed: %w\nOutput: %s", err, out)
	}
	log("  ✓ %s завершён", opName)

	// После смены домена — перегенерируем клиентский xray config.json
	newClientCfg := ""
	if op == QuickOpDomain {
		xrayPort := p.XrayRealityPort
		serverName := p.ActiveDomain
		newClientCfg = payload.GenerateXrayClientConfig(
			p.AWGServerIP,
			xrayPort,
			p.XrayUUID,
			p.XrayPubKey,
			p.XrayShortID,
			serverName,
			p.XraySocksPort,
		)
		log("  Клиентский xray config перегенерирован (port=%s sni=%s)", xrayPort, serverName)
	}

	return newClientCfg, nil
}

// QuickUpdateAWGKeysResult — результат пересоздания AWG ключей.
type QuickUpdateAWGKeysResult struct {
	ServerPriv, ServerPub, ClientPriv, ClientPub string
}

// RegenerateAWGKeys пересоздаёт ключи и возвращает их для обновления профиля.
func RegenerateAWGKeys(p *profile.Profile, logFn func(string)) (*QuickUpdateAWGKeysResult, error) {
	c1, err := ssh.Dial(p.S1Host, p.S1Port, p.S1User, p.S1Password)
	if err != nil {
		return nil, fmt.Errorf("VPS1 SSH: %w", err)
	}
	defer c1.Close()

	params := buildParams(p)
	script, _ := payload.UpdateAWGKeys(params)
	out, err := c1.RunScript(script, logFn)
	if err != nil {
		return nil, fmt.Errorf("regen keys: %w", err)
	}

	keys := payload.ParseKeygenOutput(out)
	return &QuickUpdateAWGKeysResult{
		ServerPriv: keys.AWGServerPrivKey,
		ServerPub:  keys.AWGServerPubKey,
		ClientPriv: keys.AWGClientPrivKey,
		ClientPub:  keys.AWGClientPubKey,
	}, nil
}

// ── helpers ───────────────────────────────────────────────────────────────────

func buildParams(p *profile.Profile) payload.DeployParams {
	return payload.DeployParams{
		AWGListenPort:    p.AWGListenPort,
		AWGServerPrivKey: p.AWGServerPrivKey,
		AWGServerPubKey:  p.AWGServerPubKey,
		AWGClientPrivKey: p.AWGClientPrivKey,
		AWGClientPubKey:  p.AWGClientPubKey,
		AWGClientIP:      p.AWGClientIP,
		AWGServerIP:      p.AWGServerIP,
		MTU:              p.MTU,
		AWGJc:            p.AWGJc,
		AWGJmin:          p.AWGJmin,
		AWGJmax:          p.AWGJmax,
		AWGS1:            p.AWGS1,
		AWGS2:            p.AWGS2,
		AWGH1:            p.AWGH1,
		AWGH2:            p.AWGH2,
		AWGH3:            p.AWGH3,
		AWGH4:            p.AWGH4,
		XraySocksPort:    p.XraySocksPort,
		XrayRealityPort:  p.XrayRealityPort,
		ServerName:       p.ActiveDomain,
		XrayUUID:         p.XrayUUID,
		XrayPrivKey:      p.XrayPrivKey,
		XrayPubKey:       p.XrayPubKey,
		XrayShortID:      p.XrayShortID,
		IsDoubleHop:      false,
	}
}

func randomPort(min, max int) string {
	r := mathrand.New(mathrand.NewSource(time.Now().UnixNano()))
	return strconv.Itoa(min + r.Intn(max-min))
}

// ── Multi-user ────────────────────────────────────────────────────────────────

// AddServerUser добавляет нового пользователя на уже задеплоенный сервер.
// Генерирует AWG ключи и UUID локально, добавляет пира на сервер по SSH.
func AddServerUser(p *profile.Profile, userName string, logFn func(string)) (*profile.ServerUser, error) {
	log := func(msg string) {
		logger.Logf("[AddUser] %s", msg)
		if logFn != nil { logFn(msg) }
	}

	// Генерируем AWG ключи локально
	privKey, pubKey, err := generateWGKeys()
	if err != nil {
		return nil, fmt.Errorf("keygen: %w", err)
	}
	uuid := generateUUID()
	clientIP := p.NextClientIP()
	if clientIP == "" {
		return nil, fmt.Errorf("нет свободных IP в AWG подсети")
	}

	log(fmt.Sprintf("Новый пользователь: %s, IP: %s", userName, clientIP))

	c, err := ssh.Dial(p.S1Host, p.S1Port, p.S1User, p.S1Password)
	if err != nil {
		return nil, fmt.Errorf("SSH: %w", err)
	}
	defer c.Close()

	script, err := payload.AddUserScript(payload.UserParams{
		ClientPubKey: pubKey,
		ClientIP:     clientIP,
		XrayUUID:     uuid,
	})
	if err != nil {
		return nil, fmt.Errorf("script render: %w", err)
	}

	out, err := c.RunScript(script, func(line string) {
		logger.Debugf("[AddUser] %s", line)
		if logFn != nil { logFn("  " + line) }
	})
	if err != nil {
		logger.Debugf("[AddUser] output:\n%s", out)
		return nil, fmt.Errorf("server error: %w", err)
	}

	user := &profile.ServerUser{
		ID:              fmt.Sprintf("%d", time.Now().UnixNano()),
		Name:            userName,
		AWGClientPrivKey: privKey,
		AWGClientPubKey:  pubKey,
		AWGClientIP:      clientIP,
		XrayUUID:         uuid,
		CreatedAt:        time.Now(),
	}
	log(fmt.Sprintf("✓ Пользователь %s добавлен (IP: %s)", userName, clientIP))
	return user, nil
}

// RemoveServerUser удаляет пользователя с сервера по его ID в профиле.
func RemoveServerUser(p *profile.Profile, userID string, logFn func(string)) error {
	log := func(msg string) {
		logger.Logf("[RemoveUser] %s", msg)
		if logFn != nil { logFn(msg) }
	}

	var target *profile.ServerUser
	for i := range p.ExtraUsers {
		if p.ExtraUsers[i].ID == userID {
			target = &p.ExtraUsers[i]
			break
		}
	}
	if target == nil {
		return fmt.Errorf("пользователь %s не найден", userID)
	}

	log(fmt.Sprintf("Удаляем пользователя: %s (IP: %s)", target.Name, target.AWGClientIP))

	c, err := ssh.Dial(p.S1Host, p.S1Port, p.S1User, p.S1Password)
	if err != nil {
		return fmt.Errorf("SSH: %w", err)
	}
	defer c.Close()

	script, err := payload.RemoveUserScript(payload.UserParams{
		ClientPubKey: target.AWGClientPubKey,
		ClientIP:     target.AWGClientIP,
		XrayUUID:     target.XrayUUID,
	})
	if err != nil {
		return fmt.Errorf("script render: %w", err)
	}

	out, err := c.RunScript(script, func(line string) {
		logger.Debugf("[RemoveUser] %s", line)
		if logFn != nil { logFn("  " + line) }
	})
	if err != nil {
		logger.Debugf("[RemoveUser] output:\n%s", out)
		return fmt.Errorf("server error: %w", err)
	}

	log(fmt.Sprintf("✓ Пользователь %s удалён", target.Name))
	return nil
}

// InstallDnsmasq устанавливает dnsmasq на уже задеплоенный сервер.
func InstallDnsmasq(p *profile.Profile, logFn func(string)) error {
	log := func(msg string) {
		logger.Logf("[Dnsmasq] %s", msg)
		if logFn != nil { logFn(msg) }
	}
	log(fmt.Sprintf("Подключаемся к %s:%s...", p.S1Host, p.S1Port))
	c, err := ssh.Dial(p.S1Host, p.S1Port, p.S1User, p.S1Password)
	if err != nil {
		return fmt.Errorf("SSH: %w", err)
	}
	defer c.Close()

	script, err := payload.DnsmasqSetup(buildParams(p))
	if err != nil {
		return fmt.Errorf("script render: %w", err)
	}
	out, err := c.RunScript(script, func(line string) {
		logger.Debugf("[Dnsmasq] %s", line)
		if logFn != nil { logFn("  " + line) }
	})
	if err != nil {
		logger.Debugf("[Dnsmasq] output:\n%s", out)
		return fmt.Errorf("dnsmasq install: %w", err)
	}
	log("✓ dnsmasq установлен")
	return nil
}

// ── keygen helpers ────────────────────────────────────────────────────────────

// generateWGKeys генерирует Curve25519 ключевую пару для WireGuard/AWG.
func generateWGKeys() (privB64, pubB64 string, err error) {
	var privBytes [32]byte
	if _, err = rand.Read(privBytes[:]); err != nil {
		return
	}
	// WireGuard key clamping (RFC 7748)
	privBytes[0] &= 248
	privBytes[31] = (privBytes[31] & 127) | 64

	pubBytes, err := curve25519.X25519(privBytes[:], curve25519.Basepoint)
	if err != nil {
		return
	}
	privB64 = base64.StdEncoding.EncodeToString(privBytes[:])
	pubB64  = base64.StdEncoding.EncodeToString(pubBytes)
	return
}

// generateUUID генерирует случайный UUID v4.
func generateUUID() string {
	var b [16]byte
	rand.Read(b[:]) //nolint
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func shortKey(k string) string {
	if len(k) > 12 {
		return k[:12]
	}
	return k
}

