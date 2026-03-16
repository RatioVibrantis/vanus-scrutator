// internal/client/manager.go
//
// Connect sequence:
//   1. Определить шлюз
//   2. Добавить маршрут VPS/32 → физический шлюз
//   3. Записать AWG конфиг
//   4. Поднять AmneziaWG (WinTun #1) → 10.8.0.1 доступен
//   5. Восстановить маршрут VPS/32 (AWG затёр 0.0.0.0/0)
//   6. Запустить xray.exe клиент → 10.8.0.1:443 (VLESS Reality через AWG)
//      xray клиент поднимает локальный SOCKS5 на 127.0.0.1:XraySocksPort
//   7. Поднять tun2socks (WinTun #2) → весь трафик через 127.0.0.1:SocksPort
//      ИЛИ установить системный прокси → 127.0.0.1:SocksPort
//   8. MTU + Kill-Switch опционально
package client

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/yourorg/vanus-scrutator/internal/logger"
	"github.com/yourorg/vanus-scrutator/internal/routing"
)

// State — состояние туннеля.
type State int

const (
	StateDisconnected State = iota
	StateConnecting
	StateConnected
	StateError
)

func (s State) String() string {
	switch s {
	case StateDisconnected:
		return "Отключён"
	case StateConnecting:
		return "Подключение..."
	case StateConnected:
		return "Подключён"
	case StateError:
		return "Ошибка"
	}
	return "?"
}

// Event — событие от менеджера туннеля.
type Event struct {
	State   State
	Message string
	Err     error
	Traffic *TrafficStats // не nil только для тик-событий трафика
}

// TrafficStats — мгновенная скорость на AWG интерфейсе.
type TrafficStats struct {
	UpBps     int64 // байт/сек исходящий
	DownBps   int64 // байт/сек входящий
	UpTotal   int64 // всего байт за сессию
	DownTotal int64 // всего байт за сессию
}

// ConnectParams — параметры подключения.
type ConnectParams struct {
	VPS1IP          string
	AWGListenPort   string
	AWGClientConfig string // содержимое .conf файла
	AWGClientIP     string // 10.8.0.2
	AWGServerIP     string // 10.8.0.1 — IP сервера внутри AWG
	XraySocksPort   string // локальный SOCKS5 от xray клиента (127.0.0.1:1080)
	XrayClientDir   string // папка с xray.exe клиентом
	XrayClientCfg   string // содержимое client config.json
	TunMode         string // "tun2socks"
	TunAddrCIDR     string
	MTU             int
}

const tunnelName = "vanus"

// Manager управляет жизненным циклом туннеля.
type Manager struct {
	mu           sync.Mutex
	state        State
	lastVPSIP    string
	lastAWGSrvIP string
	awgDir       string
	tunDir       string
	awgCfgPath   string
	gwInfo       *routing.GatewayInfo
	tun2socksCmd *exec.Cmd
	xrayClientCmd *exec.Cmd
	xrayClientDir string // запомниаем для RestartXrayClient
	Events       chan Event
}

func NewManager(awgDir, tunDir string) *Manager {
	// Чистим зависшие процессы от предыдущего (в т.ч. аварийного) запуска
	exec.Command("cmd", "/c", "taskkill /F /IM tun2socks.exe >nul 2>&1").Run() //nolint
	exec.Command("cmd", "/c", "taskkill /F /IM xray.exe >nul 2>&1").Run()      //nolint
	time.Sleep(1500 * time.Millisecond) // ждём пока WinTun сам освободит адаптер
	return &Manager{
		awgDir: awgDir,
		tunDir: tunDir,
		Events: make(chan Event, 32),
	}
}

func (m *Manager) State() State {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.state
}

// Connect запускает туннель в отдельной горутине.
func (m *Manager) Connect(p ConnectParams) {
	m.mu.Lock()
	if m.state == StateConnecting || m.state == StateConnected {
		m.mu.Unlock()
		return
	}
	m.state = StateConnecting
	m.mu.Unlock()

	m.emit(StateConnecting, "Подключение...")
	go m.connectLoop(p)
}

// Disconnect останавливает туннель.
func (m *Manager) Disconnect() {
	m.mu.Lock()
	vpsIP    := m.lastVPSIP
	srvIP    := m.lastAWGSrvIP
	m.state = StateDisconnected
	m.mu.Unlock()
	logger.Log("[Tunnel] =================== DISCONNECT ===================")
	m.stopTun2socks()
	m.stopXrayClient()
	routing.RemoveTunRoutes(srvIP)    // убираем 10.8.0.1/32 + 0.0.0.0/1 + 128.0.0.0/1
	m.stopAWG()
	if vpsIP != "" {
		routing.RemoveVPSRoute(vpsIP)
	}
	routing.RestoreSysProxy()
	routing.RestoreDNS()
	logger.Log("[Tunnel] DISCONNECT DONE")
	m.emit(StateDisconnected, "Отключён")
}

func (m *Manager) connectLoop(p ConnectParams) {
	defer func() {
		if r := recover(); r != nil {
			buf := make([]byte, 4096)
			n := runtime.Stack(buf, false)
			logger.Errorf("[Tunnel] PANIC: %v\n%s", r, buf[:n])
			m.mu.Lock()
			m.state = StateError
			m.mu.Unlock()
			m.emit(StateError, fmt.Sprintf("PANIC: %v", r))
		}
	}()
	logger.Log("[Tunnel] =================== CONNECT START ===================")
	logger.Debugf("[Tunnel] VPS=%s AWGPort=%s ClientIP=%s SocksPort=%s TunMode=%s",
		p.VPS1IP, p.AWGListenPort, p.AWGClientIP, p.XraySocksPort, p.TunMode)

	log := func(msg string) {
		logger.Logf("[Tunnel] %s", msg)
		m.emit(StateConnecting, msg)
	}
	fail := func(err error) {
		logger.Errorf("[Tunnel] FAIL: %v", err)
		m.mu.Lock()
		m.state = StateError
		m.mu.Unlock()
		m.emit(StateError, err.Error())
	}

	// Проверяем бинарники
	if err := m.checkBinaries(p.TunMode); err != nil {
		fail(err)
		return
	}
	log("Бинарники OK")

	// Зачистка — убиваем зависший tun2socks и xray от прошлой сессии если есть
	exec.Command("cmd", "/c", "taskkill /F /IM tun2socks.exe >nul 2>&1").Run() //nolint
	exec.Command("cmd", "/c", "taskkill /F /IM xray.exe >nul 2>&1").Run()      //nolint
	time.Sleep(500 * time.Millisecond) // пауза после kill — WinTun освобождает адаптер

	// Шаг 1: шлюз
	log("Определяем сетевой шлюз...")
	gw, err := routing.ParseGateway()
	if err != nil {
		fail(fmt.Errorf("не удалось определить шлюз: %w", err))
		return
	}
	m.gwInfo = gw
	log(fmt.Sprintf("Шлюз: %s  интерфейс: %s  IP: %s", gw.Gateway, gw.Interface, gw.LocalIP))
	logger.Debugf("[Tunnel] GW=%s LocalIP=%s Iface=%s", gw.Gateway, gw.LocalIP, gw.Interface)

	// Шаг 2: маршрут VPS/32 → физический шлюз (до AWG)
	log(fmt.Sprintf("Маршрут VPS %s → %s ...", p.VPS1IP, gw.Gateway))
	if err := routing.AddVPSRoute(p.VPS1IP, gw.Gateway); err != nil {
		logger.Errorf("[Tunnel] VPS route (non-fatal): %v", err)
	} else {
		log(fmt.Sprintf("Маршрут %s/32 → %s ✓", p.VPS1IP, gw.Gateway))
	}

	// Шаг 3: AWG конфиг — убираем DNS и ограничиваем AllowedIPs только AWG подсетью.
	// AWG с AllowedIPs=0.0.0.0/0 добавляет маршрут metric=0 который ломает tun2socks.
	// Маршрутизацией всего трафика занимается наш код через vanus-tun.
	m.awgCfgPath = filepath.Join(m.awgDir, tunnelName+".conf")
	awgCfg := stripDNSFromAWGConfig(p.AWGClientConfig)
	awgCfg = restrictAWGAllowedIPs(awgCfg, "10.8.0.0/24")
	if err := os.WriteFile(m.awgCfgPath, []byte(awgCfg), 0600); err != nil {
		fail(fmt.Errorf("write awg config: %w", err))
		return
	}
	log("AWG config записан: " + m.awgCfgPath)
	logger.Debugf("[Tunnel] AWG config:\n%s", awgCfg)

	// Шаг 4: поднять AWG
	m.stopAWG()
	time.Sleep(300 * time.Millisecond)
	log("Поднимаем AmneziaWG...")
	if err := m.startAWG(); err != nil {
		routing.RemoveVPSRoute(p.VPS1IP)
		fail(fmt.Errorf("AWG запуск: %w", err))
		return
	}
	time.Sleep(2 * time.Second)
	log(fmt.Sprintf("WinTun '%s' поднят ✓", tunnelName))

	// Шаг 5: восстанавливаем маршрут VPS/32 — AWG с 0.0.0.0/0 его затёр
	log(fmt.Sprintf("Восстанавливаем маршрут VPS %s → %s...", p.VPS1IP, gw.Gateway))
	if err := routing.AddVPSRoute(p.VPS1IP, gw.Gateway); err != nil {
		logger.Errorf("[Tunnel] VPS route restore (non-fatal): %v", err)
	} else {
		log(fmt.Sprintf("Маршрут %s/32 → %s ✓ (restored)", p.VPS1IP, gw.Gateway))
	}

	// Шаг 5.5: ждём AWG handshake с пиром (xray не ответит пока AWG не поднялся)
	log("Ожидаем AWG handshake с сервером...")
	if err := m.waitAWGPeer(p.VPS1IP, 15*time.Second); err != nil {
		logger.Errorf("[Tunnel] AWG peer wait: %v (продолжаем)", err)
		log("⚠ AWG handshake timeout — продолжаем")
	} else {
		log("AWG handshake ✓")
	}

	// Шаг 6: xray клиент (если указан конфиг и директория)
	// xray клиент подключается к VPS Reality через AWG туннель
	// и поднимает локальный SOCKS5 на 127.0.0.1:XraySocksPort
	if p.XrayClientDir != "" && p.XrayClientCfg != "" {
		log("Запускаем xray клиент...")
		if err := m.startXrayClient(p.XrayClientDir, p.XrayClientCfg); err != nil {
			logger.Errorf("[Tunnel] xray client (non-fatal): %v", err)
			log(fmt.Sprintf("⚠ xray клиент: %v", err))
		} else {
			log("xray клиент ✓")
		}
	}

	// socksAddr — всегда локальный (xray клиент на Windows)
	localSocksPort := p.XraySocksPort
	if localSocksPort == "" {
		localSocksPort = "1080"
	}
	socksAddr := "127.0.0.1:" + localSocksPort

	switch p.TunMode {
	case "tun2socks":
		log(fmt.Sprintf("Запускаем tun2socks → %s ...", socksAddr))
		if err := m.startTun2socks(socksAddr, p.TunAddrCIDR, p.AWGServerIP); err != nil {
			m.stopXrayClient()
			m.stopAWG()
			routing.RemoveVPSRoute(p.VPS1IP)
			fail(fmt.Errorf("tun2socks: %w", err))
			return
		}
		log("tun2socks ✓")
		// DNS на AWG интерфейс (vanus) → dnsmasq на VPS, 10.8.0.1 недостижим вне туннеля
		if err := routing.SetTunDNS(p.AWGServerIP); err != nil {
			logger.Errorf("[Tunnel] SetTunDNS (non-fatal): %v", err)
		} else {
			log(fmt.Sprintf("DNS → vanus/AWG (%s) ✓", p.AWGServerIP))
		}
	case "sysproxy":
		log(fmt.Sprintf("Устанавливаем системный прокси → %s ...", socksAddr))
		if err := routing.SetSysProxy(socksAddr); err != nil {
			logger.Errorf("[Tunnel] sysproxy (non-fatal): %v", err)
		} else {
			log("Системный прокси ✓")
		}
	default:
		log(fmt.Sprintf("TunMode=%q — только AWG + xray клиент", p.TunMode))
	}

	// Логируем таблицу маршрутов после всех изменений
	routeOut, _ := exec.Command("cmd", "/c", "chcp 65001 >nul && route print").CombinedOutput()
	logger.Debugf("[Tunnel] Route table (final):\n%s", string(routeOut))

	// Шаг 7: MTU — автодетект через ping до VPS
	awgIface, _ := routing.GetAWGInterfaceName()
	if awgIface == "" { awgIface = tunnelName }
	if awgIface != "" {
		mtu := p.MTU
		if mtu <= 0 { mtu = 1380 }

		// Автодетект если VPS IP известен
		if p.VPS1IP != "" {
			log("Определяем оптимальный MTU...")
			detected := routing.DetectOptimalMTU(p.VPS1IP)
			if detected > 0 {
				mtu = detected
			}
		}

		logger.Debugf("[Tunnel] AWG iface: %s", awgIface)
		if err := routing.SetMTU(awgIface, mtu); err != nil {
			logger.Errorf("[Tunnel] SetMTU: %v", err)
		} else {
			log(fmt.Sprintf("MTU=%d на %s ✓", mtu, awgIface))
		}
	}

	// Шаг 8: Kill-Switch

	m.mu.Lock()
	m.state = StateConnected
	m.lastVPSIP    = p.VPS1IP
	m.lastAWGSrvIP = p.AWGServerIP
	m.mu.Unlock()

	// Диагностика после подключения
	go func() {
		time.Sleep(2 * time.Second)
		logger.Debug("[Diag] ── POST-CONNECT DIAGNOSTICS ──")

		// 1. Проверяем AWG peer через ping 10.8.0.1
		out, _ := exec.Command("cmd", "/c", "ping -n 3 10.8.0.1").CombinedOutput()
		logger.Debugf("[Diag] ping 10.8.0.1:\n%s", string(out))

		// 2. Проверяем SOCKS5 TCP
		conn, err := net.DialTimeout("tcp", "127.0.0.1:1080", 3*time.Second)
		if err != nil {
			logger.Logf("[Diag] SOCKS5 :1080 FAIL — %v", err)
		} else {
			conn.Close()
			logger.Log("[Diag] SOCKS5 :1080 ✓")
		}

		// 3. TCP 1.1.1.1:53 через tun
		conn2, err := net.DialTimeout("tcp", "1.1.1.1:53", 5*time.Second)
		if err != nil {
			logger.Logf("[Diag] TCP 1.1.1.1:53 FAIL — %v", err)
		} else {
			conn2.Close()
			logger.Log("[Diag] TCP 1.1.1.1:53 ✓")
		}

		// 4. Финальная таблица маршрутов — только в файл
		routeFinal, _ := exec.Command("cmd", "/c", "chcp 65001 >nul && route print -4").CombinedOutput()
		logger.Debugf("[Diag] Route table IPv4:\n%s", string(routeFinal))

		logger.Debug("[Diag] ── END DIAGNOSTICS ──")
	}()

	logger.Log("[Tunnel] =================== CONNECT DONE ===================")
	m.emit(StateConnected, fmt.Sprintf("Подключён (%s)", socksAddr))

	// Запускаем монитор трафика
	go m.trafficMonitor()
}

// ── AWG ───────────────────────────────────────────────────────────────────────

func (m *Manager) startAWG() error {
	awgExe := filepath.Join(m.awgDir, "amneziawg.exe")
	cmd := exec.Command(awgExe, "/installtunnelservice", m.awgCfgPath)
	cmd.Dir = m.awgDir
	out, err := cmd.CombinedOutput()
	logger.Debugf("[Tunnel] installtunnelservice: err=%v out=%q", err, strings.TrimSpace(string(out)))
	if err != nil {
		return fmt.Errorf("amneziawg /installtunnelservice: %s — %w", strings.TrimSpace(string(out)), err)
	}
	return nil
}

func (m *Manager) stopAWG() {
	awgExe := filepath.Join(m.awgDir, "amneziawg.exe")
	out, err := exec.Command(awgExe, "/uninstalltunnelservice", tunnelName).CombinedOutput()
	logger.Debugf("[Tunnel] uninstalltunnelservice: err=%v out=%q", err, strings.TrimSpace(string(out)))
	if err != nil {
		_, _ = exec.Command("sc", "stop", "AmneziaWGTunnel$"+tunnelName).CombinedOutput()
		_, _ = exec.Command("sc", "delete", "AmneziaWGTunnel$"+tunnelName).CombinedOutput()
	}
}

// ── tun2socks ─────────────────────────────────────────────────────────────────

func (m *Manager) startTun2socks(socksAddr, tunAddrCIDR, awgServerIP string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	tunExe := filepath.Join(m.tunDir, "tun2socks.exe")
	if _, err := os.Stat(tunExe); err != nil {
		return fmt.Errorf("tun2socks.exe не найден: %s", tunExe)
	}

	// IP назначаем через -tun-post-up — tun2socks поддерживает этот флаг
	const tunIP   = "198.18.0.1"
	const tunMask = "255.254.0.0"
	postUp := fmt.Sprintf("netsh interface ipv4 set address name=vanus-tun static %s %s", tunIP, tunMask)

	cmd := exec.Command(tunExe,
		"-device",       "tun://vanus-tun",
		"-proxy",        "socks5://"+socksAddr,
		"-tun-post-up",  postUp,
	)
	cmd.Dir = m.tunDir
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CreationFlags: 0x08000000,
		HideWindow:    true,
	}

	stdout, _ := cmd.StdoutPipe()
	stderr, _ := cmd.StderrPipe()

	if err := cmd.Start(); err != nil {
		return fmt.Errorf("tun2socks start: %w", err)
	}
	m.tun2socksCmd = cmd
	logger.Logf("[Tunnel] tun2socks started pid=%d socks=%s", cmd.Process.Pid, socksAddr)

	go func() {
		buf := make([]byte, 4096)
		for {
			n, err := stdout.Read(buf)
			if n > 0 { logger.Debugf("[tun2socks] %s", strings.TrimSpace(string(buf[:n]))) }
			if err != nil { break }
		}
	}()
	go func() {
		buf := make([]byte, 4096)
		for {
			n, err := stderr.Read(buf)
			if n > 0 { logger.Debugf("[tun2socks:err] %s", strings.TrimSpace(string(buf[:n]))) }
			if err != nil { break }
		}
	}()
	go func() {
		err := cmd.Wait()
		logger.Debugf("[Tunnel] tun2socks exited: %v", err)
	}()

	// Ждём пока tun2socks создаст интерфейс и post-up netsh отработает
	logger.Log("[Tunnel] Ждём инициализации vanus-tun (3s)...")
	time.Sleep(3 * time.Second)
	logger.Log("[Tunnel] vanus-tun готов ✓")


	// Добавляем маршруты через vanus-tun с явным IF index
	logger.Log("[Tunnel] Добавляем TUN маршруты 0/1 + 128/1 через vanus-tun...")
	if err := routing.AddTunRoutes("vanus-tun", awgServerIP); err != nil {
		return fmt.Errorf("tun маршруты: %w", err)
	}
	logger.Log("[Tunnel] TUN маршруты добавлены ✓")

	return nil
}



func (m *Manager) stopTun2socks() {
	m.mu.Lock()
	cmd := m.tun2socksCmd
	m.tun2socksCmd = nil
	m.mu.Unlock()

	if cmd != nil && cmd.Process != nil {
		_ = cmd.Process.Kill()
		logger.Debugf("[Tunnel] tun2socks killed (pid=%d)", cmd.Process.Pid)
		// Ждём реального завершения процесса — только тогда WinTun отпускает адаптер
		done := make(chan struct{})
		go func() { cmd.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			logger.Debugf("[Tunnel] tun2socks wait timeout — продолжаем")
		}
	}
	out, err := exec.Command("cmd", "/c", "chcp 65001 >nul && taskkill /F /IM tun2socks.exe").CombinedOutput()
	logger.Debugf("[Tunnel] taskkill tun2socks: err=%v out=%q", err, strings.TrimSpace(string(out)))
	time.Sleep(2000 * time.Millisecond) // ждём пока WinTun освободит адаптер
}

// ── misc ─────────────────────────────────────────────────────────────────────

func (m *Manager) checkBinaries(tunMode string) error {
	required := map[string]string{
		"amneziawg.exe":    filepath.Join(m.awgDir, "amneziawg.exe"),
		"wintun.dll(awg)":  filepath.Join(m.awgDir, "wintun.dll"),
	}
	if tunMode == "tun2socks" {
		required["tun2socks.exe"] = filepath.Join(m.tunDir, "tun2socks.exe")
		required["wintun.dll(tun)"] = filepath.Join(m.tunDir, "wintun.dll")
	}
	var missing []string
	for name, path := range required {
		if _, err := os.Stat(path); err != nil {
			missing = append(missing, fmt.Sprintf("  %s → %s", name, path))
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("отсутствуют файлы:\n%s", strings.Join(missing, "\n"))
	}
	logger.Debugf("[Tunnel] Binaries OK: awgDir=%s tunDir=%s mode=%s", m.awgDir, m.tunDir, tunMode)
	return nil
}

func (m *Manager) emit(state State, msg string) {
	select {
	case m.Events <- Event{State: state, Message: msg}:
	default:
	}
}

// trafficMonitor шлёт heartbeat тик раз в секунду пока туннель подключён.
// Никаких системных вызовов — UI просто мигает стрелками.
func (m *Manager) trafficMonitor() {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()

	for range ticker.C {
		m.mu.Lock()
		st := m.state
		m.mu.Unlock()
		if st != StateConnected {
			return
		}
		select {
		case m.Events <- Event{State: StateConnected, Traffic: &TrafficStats{}}:
		default:
		}
	}
}

// waitAWGPeer ждёт пока AWG поднимет соединение с пиром.
// Пингует AWG server IP (10.8.0.1) до успеха или таймаута.
func (m *Manager) waitAWGPeer(serverIP string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	awgServerIP := "10.8.0.1" // всегда фиксированный внутренний IP
	_ = serverIP
	for time.Now().Before(deadline) {
		cmd := exec.Command("ping", "-n", "1", "-w", "500", awgServerIP)
		cmd.SysProcAttr = &syscall.SysProcAttr{
			CreationFlags: 0x08000000,
			HideWindow:    true,
		}
		if err := cmd.Run(); err == nil {
			return nil
		}
		time.Sleep(500 * time.Millisecond)
	}
	return fmt.Errorf("peer %s не ответил за %s", awgServerIP, timeout)
}

// stripDNSFromAWGConfig убирает строку DNS= из AWG конфига.
// DNS в AWG конфиге ломает маршрутизацию с tun2socks — Windows направляет
// DNS запросы через AWG, tun2socks не может форвардить UDP через SOCKS5.
func stripDNSFromAWGConfig(cfg string) string {
	var lines []string
	for _, line := range strings.Split(cfg, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "DNS") && strings.Contains(trimmed, "=") {
			continue
		}
		lines = append(lines, line)
	}
	return strings.Join(lines, "\n")
}

// restrictAWGAllowedIPs заменяет AllowedIPs = 0.0.0.0/0 на только AWG подсеть.
// Это предотвращает добавление AWG маршрута 0.0.0.0/0 который ломает tun2socks.
// Маршрутизацией всего трафика занимается наш код через vanus-tun.
func restrictAWGAllowedIPs(cfg, awgSubnet string) string {
	var lines []string
	for _, line := range strings.Split(cfg, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "AllowedIPs") && strings.Contains(trimmed, "=") {
			lines = append(lines, "AllowedIPs = "+awgSubnet)
			continue
		}
		lines = append(lines, line)
	}
	return strings.Join(lines, "\n")
}


// ── xray client ───────────────────────────────────────────────────────────────

// startXrayClient запускает xray.exe как клиент с заданным конфигом.
// xrayDir — папка с xray.exe (напр. Vanus_Scrutator\xray\)
// cfgJSON — содержимое config.json клиента
func (m *Manager) startXrayClient(xrayDir, cfgJSON string) error {
	xrayExe := filepath.Join(xrayDir, "xray.exe")
	if _, err := os.Stat(xrayExe); err != nil {
		return fmt.Errorf("xray.exe не найден: %s", xrayExe)
	}

	// Пишем конфиг во временный файл рядом с xray.exe
	cfgPath := filepath.Join(xrayDir, "config.json")
	if err := os.WriteFile(cfgPath, []byte(cfgJSON), 0600); err != nil {
		return fmt.Errorf("write xray config: %w", err)
	}

	cmd := exec.Command(xrayExe, "-c", cfgPath)
	cmd.Dir = xrayDir
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CreationFlags: 0x08000000,
		HideWindow:    true,
	}

	stderr, _ := cmd.StderrPipe()
	stdout, _ := cmd.StdoutPipe()

	if err := cmd.Start(); err != nil {
		return fmt.Errorf("xray start: %w", err)
	}

	m.mu.Lock()
	m.xrayClientCmd = cmd
	m.xrayClientDir = xrayDir
	m.mu.Unlock()

	logger.Debugf("[Tunnel] xray client started pid=%d cfg=%s", cmd.Process.Pid, cfgPath)

	go func() {
		buf := make([]byte, 4096)
		for {
			n, err := stdout.Read(buf)
			if n > 0 { logger.Debugf("[xray] %s", strings.TrimSpace(string(buf[:n]))) }
			if err != nil { break }
		}
	}()
	go func() {
		buf := make([]byte, 4096)
		for {
			n, err := stderr.Read(buf)
			if n > 0 { logger.Debugf("[xray:err] %s", strings.TrimSpace(string(buf[:n]))) }
			if err != nil { break }
		}
	}()
	go func() {
		err := cmd.Wait()
		logger.Debugf("[Tunnel] xray client exited: %v", err)
	}()

	// Ждём пока xray поднимет локальный SOCKS5 (до 5 сек)
	time.Sleep(1 * time.Second)
	return nil
}

// RestartXrayClient останавливает xray клиент и запускает его заново с новым конфигом.
// Используется при HotSwap для применения нового домена без полного переподключения.
func (m *Manager) RestartXrayClient(cfgJSON string) error {
	m.mu.Lock()
	xrayDir := m.xrayClientDir
	m.mu.Unlock()
	if xrayDir == "" {
		return fmt.Errorf("xray client dir неизвестен — подключитесь сначала")
	}
	logger.Debugf("[Tunnel] RestartXrayClient: перезапуск с новым конфигом")
	m.stopXrayClient()
	time.Sleep(500 * time.Millisecond)
	return m.startXrayClient(xrayDir, cfgJSON)
}

func (m *Manager) stopXrayClient() {
	m.mu.Lock()
	cmd := m.xrayClientCmd
	m.xrayClientCmd = nil
	m.mu.Unlock()

	if cmd != nil && cmd.Process != nil {
		_ = cmd.Process.Kill()
		logger.Debugf("[Tunnel] xray client killed (pid=%d)", cmd.Process.Pid)
		done := make(chan struct{})
		go func() { cmd.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
		}
	}
	exec.Command("cmd", "/c", "taskkill /F /IM xray.exe >nul 2>&1").Run() //nolint
}

func selfDir() string {
	exe, err := os.Executable()
	if err != nil {
		return "."
	}
	resolved, err := filepath.EvalSymlinks(exe)
	if err != nil {
		resolved = exe
	}
	return filepath.Dir(resolved)
}
