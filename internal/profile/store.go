// internal/profile/store.go
package profile

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	vscrpyto "github.com/yourorg/vanus-scrutator/internal/crypto"
)

// ServerUser — дополнительный пользователь туннеля (не владелец).
// Шарит AWG сервер, имеет свои ключи и UUID xray.
type ServerUser struct {
	ID              string    `json:"id"`
	Name            string    `json:"name"`
	AWGClientPrivKey string   `json:"awg_client_priv_key"`
	AWGClientPubKey  string   `json:"awg_client_pub_key"`
	AWGClientIP      string   `json:"awg_client_ip"`  // 10.8.0.3, .4, ...
	XrayUUID         string   `json:"xray_uuid"`
	CreatedAt        time.Time `json:"created_at"`
}

// Profile — полная конфигурация туннеля.
type Profile struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`

	Mode string `json:"mode"` // зарезервировано, всегда "single"

	// VPS1 — точка входа (AWG + xray)
	S1Host     string `json:"s1_host"`
	S1Port     string `json:"s1_port"`
	S1User     string `json:"s1_user"`
	S1Password string `json:"s1_password"`

	// AWG параметры
	AWGListenPort    string `json:"awg_listen_port"`     // рандом при деплое (40000-65000)
	AWGServerPrivKey string `json:"awg_server_priv_key,omitempty"`
	AWGServerPubKey  string `json:"awg_server_pub_key,omitempty"`
	AWGClientPrivKey string `json:"awg_client_priv_key,omitempty"`
	AWGClientPubKey  string `json:"awg_client_pub_key,omitempty"`
	AWGClientIP      string `json:"awg_client_ip"`  // напр. 10.8.0.2
	AWGServerIP      string `json:"awg_server_ip"`  // напр. 10.8.0.1
	MTU              int    `json:"mtu"`

	// AWG Junk obfuscation
	AWGJc   int `json:"awg_jc"`
	AWGJmin int `json:"awg_jmin"`
	AWGJmax int `json:"awg_jmax"`
	AWGS1   int `json:"awg_s1"`
	AWGS2   int `json:"awg_s2"`
	AWGH1   int `json:"awg_h1"`
	AWGH2   int `json:"awg_h2"`
	AWGH3   int `json:"awg_h3"`
	AWGH4   int `json:"awg_h4"`

	// Xray на сервере
	XraySocksPort string `json:"xray_socks_port"` // SOCKS5 внутри AWG туннеля (1080)

	// Xray Reality (Double Hop VPS1→VPS2)
	XrayRealityPort string `json:"xray_reality_port,omitempty"` // 443
	XrayUUID        string `json:"xray_uuid,omitempty"`
	XrayPrivKey     string `json:"xray_priv_key,omitempty"`
	XrayPubKey      string `json:"xray_pub_key,omitempty"`
	XrayShortID     string `json:"xray_short_id,omitempty"`

	// Домены маскировки (Reality)
	ActiveDomain string   `json:"active_domain"`
	Domains      []string `json:"domains"`

	// HotSwap
	HotSwapEnabled  bool `json:"hot_swap_enabled"`
	HotSwapInterval int  `json:"hot_swap_interval"`


	// Клиентский конфиг AWG — генерируется после Deploy
	ClientAWGConfig string `json:"client_awg_config,omitempty"`

	// Настройки клиента Windows
	TunMode      string `json:"tun_mode"`       // "tun2socks" | "sysproxy"
	TunAddrCIDR  string `json:"tun_addr_cidr"`
	XrayClientDir string `json:"xray_client_dir,omitempty"` // путь к xray.exe клиента
	XrayClientCfg string `json:"xray_client_cfg,omitempty"` // config.json клиента (генерируется при деплое)

	// Автозапуск
	AutoStart    bool `json:"auto_start"`    // запуск с Windows
	AutoConnect  bool `json:"auto_connect"`  // автоподключение при старте
	StartMinimized bool `json:"start_minimized"`

	DeployedAt *time.Time `json:"deployed_at,omitempty"`
	DeployOK   bool       `json:"deploy_ok"`
	LastUsed   time.Time  `json:"last_used,omitempty"`

	// Дополнительные пользователи туннеля (шарят сервер, свои ключи)
	ExtraUsers []ServerUser `json:"extra_users,omitempty"`
}

// NextClientIP возвращает следующий свободный IP в AWG подсети.
// Главный пользователь занимает AWGClientIP (10.8.0.2), доп — 10.8.0.3, .4...
func (p *Profile) NextClientIP() string {
	used := map[string]bool{p.AWGClientIP: true}
	for _, u := range p.ExtraUsers {
		used[u.AWGClientIP] = true
	}
	// Вычисляем префикс из AWGServerIP (10.8.0.1 → "10.8.0")
	parts := strings.Split(p.AWGServerIP, ".")
	if len(parts) != 4 {
		parts = []string{"10", "8", "0", "1"}
	}
	prefix := parts[0] + "." + parts[1] + "." + parts[2]
	for i := 2; i <= 254; i++ {
		ip := fmt.Sprintf("%s.%d", prefix, i)
		if !used[ip] {
			return ip
		}
	}
	return ""
}

// CloneForUser создаёт профиль для экспорта доп. пользователю.
// Убирает SSH-пароль, приватные ключи сервера — только то что нужно клиенту.
func (p *Profile) CloneForUser(u ServerUser) *Profile {
	cp := *p
	// Клиентские данные пользователя
	cp.AWGClientPrivKey = u.AWGClientPrivKey
	cp.AWGClientPubKey  = u.AWGClientPubKey
	cp.AWGClientIP      = u.AWGClientIP
	cp.XrayUUID         = u.XrayUUID
	cp.Name             = p.Name + " [" + u.Name + "]"
	// Убираем чувствительные данные владельца
	cp.S1Password        = ""
	cp.AWGServerPrivKey  = ""
	cp.XrayPrivKey       = ""
	cp.ExtraUsers        = nil
	cp.DeployOK          = false
	cp.DeployedAt        = nil
	cp.ID                = newID()
	cp.CreatedAt         = time.Now()
	cp.UpdatedAt         = time.Now()
	// Регенерируем ClientAWGConfig с ключами этого пользователя
	return &cp
}

// DefaultProfile возвращает профиль с разумными дефолтами.
func DefaultProfile() *Profile {
	return &Profile{
		Mode:            "single",
		S1Port:          "22",
		S1User:          "root",
		AWGClientIP:     "10.8.0.2",
		AWGServerIP:     "10.8.0.1",
		AWGListenPort:   "",  // заполняется при деплое
		XraySocksPort:   "1080",
		XrayRealityPort: "443",
		MTU:             1380,
		AWGJc:           4,
		AWGJmin:         50,
		AWGJmax:         1000,
		AWGS1:           15,
		AWGS2:           24,
		AWGH1:           1,
		AWGH2:           2,
		AWGH3:           3,
		AWGH4:           4,
		ActiveDomain:    "www.microsoft.com",
		Domains:         []string{"kinopoisk.ru", "youtube.com", "microsoft.com"},
		HotSwapInterval: 30,
		TunMode:         "tun2socks",
		TunAddrCIDR:     "10.9.0.1/30",
	}
}

// Clone возвращает полную копию профиля.
func (p *Profile) Clone() *Profile {
	if p == nil {
		return nil
	}
	cp := *p
	if p.Domains != nil {
		cp.Domains = make([]string, len(p.Domains))
		copy(cp.Domains, p.Domains)
	}
	if p.DeployedAt != nil {
		t := *p.DeployedAt
		cp.DeployedAt = &t
	}
	return &cp
}

// Store — потокобезопасное хранилище профилей.
type Store struct {
	mu        sync.RWMutex
	profiles  map[string]*Profile
	path      string
	masterKey string // мастер-пароль для шифрования, пустой = без шифрования
}

type storeFile struct {
	Version  int        `json:"version"`
	Profiles []*Profile `json:"profiles"`
}

func NewStore() (*Store, error) {
	dir, err := storeDir()
	if err != nil {
		return nil, fmt.Errorf("get store dir: %w", err)
	}
	path := filepath.Join(dir, "vanus_profiles.json")
	s := &Store{profiles: make(map[string]*Profile), path: path}
	err = s.load()
	if err != nil && !os.IsNotExist(err) {
		// Если файл зашифрован — не падаем, ждём пароль через SetMasterKey + Reload
		if err.Error() == "файл профилей зашифрован, требуется мастер-пароль" {
			return s, nil
		}
		return nil, fmt.Errorf("load profiles: %w", err)
	}
	return s, nil
}

func storeDir() (string, error) {
	exePath, err := os.Executable()
	if err != nil {
		return os.Getwd()
	}
	resolved, err := filepath.EvalSymlinks(exePath)
	if err != nil {
		resolved = exePath
	}
	dir := filepath.Dir(resolved)
	testFile := filepath.Join(dir, ".vanus_write_test")
	if f, err := os.Create(testFile); err == nil {
		f.Close()
		os.Remove(testFile)
		return dir, nil
	}
	return os.Getwd()
}

func (s *Store) All() []*Profile {
	s.mu.RLock()
	defer s.mu.RUnlock()
	list := make([]*Profile, 0, len(s.profiles))
	for _, p := range s.profiles {
		cp := *p
		list = append(list, &cp)
	}
	for i := 0; i < len(list)-1; i++ {
		for j := i + 1; j < len(list); j++ {
			if list[j].CreatedAt.After(list[i].CreatedAt) {
				list[i], list[j] = list[j], list[i]
			}
		}
	}
	return list
}

func (s *Store) Get(id string) (*Profile, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	p, ok := s.profiles[id]
	if !ok {
		return nil, false
	}
	cp := *p
	return &cp, true
}

func (s *Store) Save(p *Profile) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if p.ID == "" {
		p.ID = newID()
	}
	now := time.Now()
	if p.CreatedAt.IsZero() {
		p.CreatedAt = now
	}
	p.UpdatedAt = now
	cp := *p
	s.profiles[p.ID] = &cp
	return s.saveLocked()
}

func (s *Store) Delete(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.profiles, id)
	return s.saveLocked()
}

func (s *Store) Export(id string) ([]byte, error) {
	p, ok := s.Get(id)
	if !ok {
		return nil, fmt.Errorf("profile %s not found", id)
	}
	return json.MarshalIndent(p, "", "  ")
}

func (s *Store) Import(data []byte) (*Profile, error) {
	var p Profile
	if err := json.Unmarshal(data, &p); err != nil {
		return nil, fmt.Errorf("unmarshal: %w", err)
	}
	p.ID = newID()
	p.Name = p.Name + " (imported)"
	if err := s.Save(&p); err != nil {
		return nil, err
	}
	return &p, nil
}

func (s *Store) StorePath() string { return s.path }

// SetMasterKey устанавливает мастер-пароль для шифрования профилей.
// Если пароль пустой — шифрование отключено.
func (s *Store) SetMasterKey(password string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.masterKey = password
}

// HasMasterKey возвращает true если мастер-пароль установлен.
func (s *Store) HasMasterKey() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.masterKey != ""
}

// Reload перезагружает профили с текущим мастер-паролем.
func (s *Store) Reload() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.profiles = make(map[string]*Profile)
	return s.load()
}

// EncryptAll шифрует существующий файл профилей текущим мастер-паролем.
func (s *Store) EncryptAll() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.saveLocked()
}

// RemoveMasterKey снимает шифрование — сохраняет профили в открытом виде.
func (s *Store) RemoveMasterKey() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.masterKey = ""
	return s.saveLocked()
}
func (s *Store) IsFileEncrypted() bool {
	data, err := os.ReadFile(s.path)
	if err != nil {
		return false
	}
	return vscrpyto.IsEncrypted(data)
}

// LastUsedProfile возвращает профиль с наибольшим LastUsed (последний использованный).
func (s *Store) LastUsedProfile() *Profile {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var best *Profile
	for _, p := range s.profiles {
		if best == nil || p.LastUsed.After(best.LastUsed) {
			cp := *p
			best = &cp
		}
	}
	return best
}

// TouchLastUsed обновляет LastUsed для профиля и сохраняет.
func (s *Store) TouchLastUsed(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if p, ok := s.profiles[id]; ok {
		p.LastUsed = time.Now()
		_ = s.saveLocked()
	}
}

func (s *Store) load() error {
	data, err := os.ReadFile(s.path)
	if err != nil {
		return err
	}

	// Если файл зашифрован — расшифровываем
	if vscrpyto.IsEncrypted(data) {
		if s.masterKey == "" {
			return fmt.Errorf("файл профилей зашифрован, требуется мастер-пароль")
		}
		data, err = vscrpyto.Decrypt(data, s.masterKey)
		if err != nil {
			return err // ErrWrongPassword или другая ошибка
		}
	}

	var f storeFile
	if err := json.Unmarshal(data, &f); err != nil {
		return fmt.Errorf("parse JSON: %w", err)
	}
	for _, p := range f.Profiles {
		s.profiles[p.ID] = p
	}
	return nil
}

func (s *Store) saveLocked() error {
	list := make([]*Profile, 0, len(s.profiles))
	for _, p := range s.profiles {
		list = append(list, p)
	}
	f := storeFile{Version: 2, Profiles: list}
	data, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}

	// Шифруем если задан мастер-пароль
	if s.masterKey != "" {
		data, err = vscrpyto.Encrypt(data, s.masterKey)
		if err != nil {
			return fmt.Errorf("encrypt profiles: %w", err)
		}
	}

	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, data, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

func newID() string {
	return fmt.Sprintf("%d", time.Now().UnixNano())
}
