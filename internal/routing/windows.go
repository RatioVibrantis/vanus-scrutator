// internal/routing/windows.go
// Маршрутизация Windows для схемы AWG-inside-Xray.
//
// Маршруты при подключении:
//   1. VPS1_IP/32      → реальный шлюз   (anti-loop для xray.exe)
//   2. 0.0.0.0/1       → AWG TUN gateway  (весь трафик через туннель)
//   3. 128.0.0.0/1     → AWG TUN gateway  (покрывает весь диапазон IPv4)
//   4. DNS серверы     → AWG TUN gateway  (anti DNS-leak)
//
// Kill-switch (Windows Firewall):
//   Block all outbound → Allow loopback + LAN + VPS1_IP
package routing

import (
	"fmt"
	"net"
	"os/exec"
	"regexp"
	"strings"
	"syscall"

	"github.com/yourorg/vanus-scrutator/internal/logger"
)

// GatewayInfo — информация об активном шлюзе.
type GatewayInfo struct {
	Gateway   string // IP шлюза, напр. 192.168.1.1
	Interface string // имя интерфейса Windows
	LocalIP   string // локальный IP машины
}

// ParseGateway автоматически определяет активный шлюз.
// Парсит `route print 0.0.0.0` — надёжнее ipconfig.
func ParseGateway() (*GatewayInfo, error) {
	out, err := runCmd("route", "print", "0.0.0.0")
	if err != nil {
		return nil, fmt.Errorf("route print: %w", err)
	}

	// Ищем строку: "   0.0.0.0   0.0.0.0   192.168.1.1   192.168.1.100   25"
	re := regexp.MustCompile(`\s+0\.0\.0\.0\s+0\.0\.0\.0\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)`)
	for _, line := range strings.Split(out, "\n") {
		m := re.FindStringSubmatch(line)
		if len(m) == 3 {
			gw := strings.TrimSpace(m[1])
			localIP := strings.TrimSpace(m[2])
			ifName, _ := ifaceByIP(localIP)
			return &GatewayInfo{
				Gateway:   gw,
				Interface: ifName,
				LocalIP:   localIP,
			}, nil
		}
	}
	return nil, fmt.Errorf("default gateway not found in routing table")
}

// AddVPSRoute добавляет специфичный маршрут к VPS через реальный шлюз.
// Вызывать ДО поднятия AWG — иначе AWG добавит 0.0.0.0/0 через себя
// и xray.exe не сможет достичь VPS (routing deadlock).
func AddVPSRoute(vpsIP, gateway string) error {
	if err := addRoute(vpsIP+"/32", gateway); err != nil {
		return fmt.Errorf("add VPS route %s via %s: %w", vpsIP, gateway, err)
	}
	return nil
}

// RemoveVPSRoute удаляет маршрут к VPS при отключении.
func RemoveVPSRoute(vpsIP string) {
	_ = delRoute(vpsIP + "/32")
}

// AddTunRoutes добавляет маршруты через tun2socks интерфейс.
// Использует PowerShell New-NetRoute — не требует IF index lookup во время инициализации WinTun.
func AddTunRoutes(tunIfaceName, awgServerIP string) error {
	// Шаг 1: маршрут xray сервера (10.8.0.1) → через AWG (anti-loop)
	// Используем PowerShell чтобы не крашить во время инициализации WinTun
	script1 := fmt.Sprintf(`
try {
	$awg = Get-NetAdapter | Where-Object { $_.Name -eq "vanus" } | Select-Object -First 1
	if ($awg) {
		New-NetRoute -InterfaceIndex $awg.InterfaceIndex -DestinationPrefix "%s/32" -NextHop "0.0.0.0" -RouteMetric 1 -ErrorAction SilentlyContinue
	}
} catch {}
`, awgServerIP)
	out, err := runPS(script1)
	logger.Debugf("[Routing] AWG server route: err=%v out=%s", err, strings.TrimSpace(out))

	// Шаг 2: весь трафик → vanus-tun через PowerShell
	script2 := fmt.Sprintf(`
try {
	$tun = Get-NetAdapter | Where-Object { $_.Name -eq "%s" } | Select-Object -First 1
	if ($tun) {
		New-NetRoute -InterfaceIndex $tun.InterfaceIndex -DestinationPrefix "0.0.0.0/1"   -NextHop "0.0.0.0" -RouteMetric 5 -ErrorAction SilentlyContinue
		New-NetRoute -InterfaceIndex $tun.InterfaceIndex -DestinationPrefix "128.0.0.0/1" -NextHop "0.0.0.0" -RouteMetric 5 -ErrorAction SilentlyContinue
		Write-Host "tun routes added idx=$($tun.InterfaceIndex)"
	} else {
		Write-Host "ERROR: adapter %s not found"
		exit 1
	}
} catch { Write-Host "ERROR: $_"; exit 1 }
`, tunIfaceName, tunIfaceName)
	out2, err2 := runPS(script2)
	logger.Debugf("[Routing] tun routes: err=%v out=%s", err2, strings.TrimSpace(out2))
	if err2 != nil {
		return fmt.Errorf("add tun routes: %w\n%s", err2, out2)
	}
	if strings.Contains(out2, "ERROR:") {
		return fmt.Errorf("add tun routes: %s", strings.TrimSpace(out2))
	}
	return nil
}

// RemoveTunRoutes удаляет маршруты tun2socks при отключении.
func RemoveTunRoutes(awgServerIP string) {
	_ = delRoute(awgServerIP + "/32")
	_ = delRoute("0.0.0.0/1")
	_ = delRoute("128.0.0.0/1")
}

// getIfaceIndex возвращает числовой индекс сетевого интерфейса по имени.
// Использует netsh который всегда возвращает актуальные индексы (в отличие от net.Interfaces()).
func getIfaceIndex(name string) (int, error) {
	out, err := runCmd("netsh", "interface", "ipv4", "show", "interfaces")
	if err == nil {
		// Парсим строки вида: "  55   connected   vanus-tun"
		for _, line := range strings.Split(out, "\n") {
			line = strings.TrimSpace(line)
			if strings.Contains(line, name) {
				fields := strings.Fields(line)
				if len(fields) >= 1 {
					var idx int
					if _, err2 := fmt.Sscanf(fields[0], "%d", &idx); err2 == nil {
						logger.Debugf("[Routing] getIfaceIndex(%q) = %d (via netsh)", name, idx)
						return idx, nil
					}
				}
			}
		}
	}
	// Fallback: net.Interfaces()
	ifaces, err2 := net.Interfaces()
	if err2 != nil {
		return 0, fmt.Errorf("interface %q not found", name)
	}
	for _, iface := range ifaces {
		if iface.Name == name {
			logger.Debugf("[Routing] getIfaceIndex(%q) = %d (via net.Interfaces fallback)", name, iface.Index)
			return iface.Index, nil
		}
	}
	return 0, fmt.Errorf("interface %q not found", name)
}


// GetTunGateway ищет gateway интерфейса vanus-tun после старта tun2socks.
// tun2socks сам назначает IP интерфейсу — нам нужно его найти.
func GetTunGateway(tunIfaceName string) (string, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return "", err
	}
	for _, iface := range ifaces {
		if iface.Name != tunIfaceName {
			continue
		}
		addrs, _ := iface.Addrs()
		for _, addr := range addrs {
			if ipnet, ok := addr.(*net.IPNet); ok && ipnet.IP.To4() != nil {
				return ipnet.IP.String(), nil
			}
		}
	}
	return "", fmt.Errorf("interface %q not found or has no IPv4", tunIfaceName)
}


// IsProcessRunning проверяет запущен ли процесс по имени (Windows tasklist).
func IsProcessRunning(processName string) bool {
	out, err := runCmd("tasklist", "/FI", "IMAGENAME eq "+processName, "/NH")
	if err != nil {
		return false
	}
	return strings.Contains(strings.ToLower(out), strings.ToLower(processName))
}

// SetMTU устанавливает MTU на интерфейсе через netsh (без PowerShell).
func SetMTU(ifaceAlias string, mtu int) error {
	_, err := runCmd("netsh", "interface", "ipv4", "set", "subinterface",
		ifaceAlias, fmt.Sprintf("mtu=%d", mtu), "store=active")
	return err
}

// GetAWGInterfaceName ищет WinTun интерфейс AmneziaWG по имени "vanus".
func GetAWGInterfaceName() (string, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return "", err
	}
	// Ищем по точному имени
	for _, iface := range ifaces {
		if iface.Name == tunnelIfaceName {
			return iface.Name, nil
		}
	}
	// Fallback — ищем WireGuard/Amnezia по описанию через netsh
	out, err := runCmd("netsh", "interface", "show", "interface")
	if err != nil {
		return "", fmt.Errorf("AWG interface not found")
	}
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if strings.Contains(strings.ToLower(line), "wireguard") ||
			strings.Contains(strings.ToLower(line), "amnezia") ||
			strings.Contains(line, tunnelIfaceName) {
			// Последнее поле строки — имя интерфейса
			fields := strings.Fields(line)
			if len(fields) > 0 {
				return fields[len(fields)-1], nil
			}
		}
	}
	return "", fmt.Errorf("AWG interface not found")
}

const tunnelIfaceName = "vanus"


// ── internal ──────────────────────────────────────────────────────────────────

func addRoute(cidr, gw string) error {
	_, n, err := net.ParseCIDR(cidr)
	if err != nil {
		return err
	}
	mask := maskDotted(n.Mask)
	_, err = runCmd("route", "add", n.IP.String(), "mask", mask, gw)
	return err
}

func delRoute(cidr string) error {
	_, n, err := net.ParseCIDR(cidr)
	if err != nil {
		return nil
	}
	mask := maskDotted(n.Mask)
	_, _ = runCmd("route", "delete", n.IP.String(), "mask", mask)
	return nil
}

func maskDotted(m net.IPMask) string {
	return fmt.Sprintf("%d.%d.%d.%d", m[0], m[1], m[2], m[3])
}

func ifaceByIP(ip string) (string, error) {
	ifaces, _ := net.Interfaces()
	for _, iface := range ifaces {
		addrs, _ := iface.Addrs()
		for _, addr := range addrs {
			var s string
			switch v := addr.(type) {
			case *net.IPNet:
				s = v.IP.String()
			case *net.IPAddr:
				s = v.IP.String()
			}
			if s == ip {
				return iface.Name, nil
			}
		}
	}
	return "unknown", nil
}

func runCmd(name string, args ...string) (string, error) {
	out, err := exec.Command(name, args...).CombinedOutput()
	return string(out), err
}

// runCmdHidden запускает команду без видимого окна (CREATE_NO_WINDOW).
func runCmdHidden(name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CreationFlags: 0x08000000,
		HideWindow:    true,
	}
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func runPS(script string) (string, error) {
	out, err := exec.Command(
		"powershell", "-NoProfile", "-NonInteractive", "-Command", script,
	).CombinedOutput()
	return string(out), err
}

// SetSysProxy устанавливает системный SOCKS5 прокси Windows.
// addr = "host:port", напр. "10.8.0.1:1080"
func SetSysProxy(addr string) error {
	// Windows системный прокси через реестр
	script := fmt.Sprintf(`
$regPath = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings"
Set-ItemProperty -Path $regPath -Name ProxyEnable -Value 1
Set-ItemProperty -Path $regPath -Name ProxyServer -Value "socks=%s"
`, addr)
	out, err := runPS(script)
	if err != nil {
		return fmt.Errorf("SetSysProxy: %w\n%s", err, out)
	}
	return nil
}

// RestoreSysProxy отключает системный прокси.
func RestoreSysProxy() {
	script := `
$regPath = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings"
Set-ItemProperty -Path $regPath -Name ProxyEnable -Value 0
`
	_, _ = runPS(script)
}

// SetTunDNS защищает от DNS-утечки:
// 1. vanus-tun → 8.8.8.8 (xray всегда работает, трафик через VPS)
// 2. vanus (AWG) → dns=10.8.0.1 (dnsmasq, если AWG работает)
// 3. физические адаптеры → 127.0.0.1 (ничего не слушает → нет утечки)
func SetTunDNS(dns string) error {
	logger.Debug("[DNS] flushdns (before set)...")
	runCmd("ipconfig", "/flushdns")

	// DNS на vanus-tun — трафик идёт через tun2socks → xray → VPS
	logger.Debug("[DNS] DNS 8.8.8.8 → vanus-tun (xray)...")
	runCmd("netsh", "interface", "ipv4", "set", "dnsservers",
		"name=vanus-tun", "source=static", "address=8.8.8.8", "validate=no")

	// DNS на vanus (AWG) — dnsmasq, только если AWG работает
	logger.Debugf("[DNS] DNS %s → vanus (AWG)...", dns)
	runCmd("netsh", "interface", "ipv4", "set", "dnsservers",
		"name=vanus", "source=static", "address="+dns, "validate=no")

	// Блокируем DNS на физических адаптерах: 127.0.0.1 → ничего не отвечает
	logger.Debug("[DNS] Блокируем DNS на физических адаптерах...")
	_, _ = runPS(`
Get-NetAdapter | Where-Object {
    $_.Status -eq "Up" -and $_.Name -notlike "vanus*"
} | ForEach-Object {
    Set-DnsClientServerAddress -InterfaceAlias $_.Name -ServerAddresses @("127.0.0.1")
}
`)

	logger.Debug("[DNS] flushdns (after set)...")
	runCmd("ipconfig", "/flushdns")

	logger.Logf("[DNS] DNS leak protection: vanus-tun→8.8.8.8, физические→заблокированы ✓")
	return nil
}

// RestoreDNS восстанавливает DNS на всех адаптерах при отключении.
func RestoreDNS() {
	logger.Debug("[DNS] flushdns (before restore)...")
	runCmd("ipconfig", "/flushdns")

	logger.Debug("[DNS] Восстанавливаем DHCP DNS на физических адаптерах...")
	_, _ = runPS(`
Get-NetAdapter | Where-Object { $_.Name -notlike "vanus*" } | ForEach-Object {
    Set-DnsClientServerAddress -InterfaceAlias $_.Name -ResetServerAddresses
}
`)

	// Сброс на vanus-интерфейсах (уйдут вместе с AWG/tun2socks, но чистим явно)
	runCmd("netsh", "interface", "ipv4", "set", "dnsservers", "name=vanus-tun", "source=dhcp")
	runCmd("netsh", "interface", "ipv4", "set", "dnsservers", "name=vanus", "source=dhcp")

	logger.Debug("[DNS] flushdns (after restore)...")
	runCmd("ipconfig", "/flushdns")
}

// DetectOptimalMTU определяет оптимальный MTU для туннеля через бинарный поиск.
// host — IP/хост VPS (пингуем до него).
// Возвращает рекомендуемый MTU для AWG интерфейса с учётом overhead.
func DetectOptimalMTU(host string) int {
	// Бинарный поиск: ищем максимальный размер пакета без фрагментации
	// ping -f (don't fragment) -l <size> -n 1 -w 1000
	lo, hi := 576, 1500
	best := lo

	for lo <= hi {
		mid := (lo + hi) / 2
		if pingSize(host, mid) {
			best = mid
			lo = mid + 1
		} else {
			hi = mid - 1
		}
	}

	// best = максимальный IP пакет без фрагментации (включая IP+ICMP заголовки)
	// ICMP overhead: 28 байт (20 IP + 8 ICMP)
	pathMTU := best

	// Overhead матрёшки:
	// AWG/WireGuard: ~60 байт (32 WG header + 16 poly1305 + IP/UDP)
	// xray/VLESS: ~50 байт
	// Итого ~80 байт запаса
	awgMTU := pathMTU - 80

	// Ограничиваем разумными пределами
	if awgMTU < 1200 {
		awgMTU = 1200
	}
	if awgMTU > 1420 {
		awgMTU = 1420
	}

	logger.Logf("[MTU] pathMTU=%d → AWG MTU=%d", pathMTU, awgMTU)
	return awgMTU
}

// pingSize пробует отправить ICMP пакет размером size байт без фрагментации.
// Возвращает true если пакет прошёл.
func pingSize(host string, size int) bool {
	// ping -n 1 -w 1000 -l <size> -f <host>
	// -f = don't fragment (только Windows)
	// size = размер payload (без IP+ICMP заголовков)
	payload := size - 28 // вычитаем IP(20) + ICMP(8)
	if payload < 0 {
		payload = 0
	}
	out, err := runCmd("ping", "-n", "1", "-w", "1000",
		"-l", fmt.Sprintf("%d", payload),
		"-f", host)
	if err != nil {
		return false
	}
	// Если фрагментация нужна — ping выдаёт "Packet needs to be fragmented"
	return !strings.Contains(out, "fragmented") &&
		!strings.Contains(out, "fragment") &&
		strings.Contains(out, "TTL=")
}
