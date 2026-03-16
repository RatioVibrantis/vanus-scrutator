// internal/ui/window.go
package ui

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"

	vcrypto "github.com/yourorg/vanus-scrutator/internal/crypto"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/app"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"

	"github.com/yourorg/vanus-scrutator/internal/client"
	"github.com/yourorg/vanus-scrutator/internal/deploy"
	"github.com/yourorg/vanus-scrutator/internal/logger"
	"github.com/yourorg/vanus-scrutator/internal/payload"
	"github.com/yourorg/vanus-scrutator/internal/profile"
	"github.com/yourorg/vanus-scrutator/internal/routing"
	sshpkg "github.com/yourorg/vanus-scrutator/internal/ssh"
	"github.com/yourorg/vanus-scrutator/internal/tray"
)

func runOnMain(f func()) { f() }

func enableBtn(b *widget.Button) {
	b.Enable()
	b.Refresh()
}
func disableBtn(b *widget.Button) {
	b.Disable()
	b.Refresh()
}

func Run() {
	a := app.New()
	w := a.NewWindow("Vanus Scrutator")
	w.Resize(fyne.NewSize(860, 640))
	w.SetFixedSize(false)

	selfExe, _ := os.Executable()
	selfExeResolved, _ := filepath.EvalSymlinks(selfExe)
	baseDir := filepath.Dir(selfExeResolved)

	store, err := profile.NewStore()
	if err != nil {
		dialog.ShowError(fmt.Errorf("profile store: %w", err), w)
	}

	mgr := client.NewManager(
		filepath.Join(baseDir, "awg"),
		filepath.Join(baseDir, "tun"),
	)

	initialProfile := profile.DefaultProfile()
	if last := store.LastUsedProfile(); last != nil {
		initialProfile = last
	}
	u := &mainUI{
		app:           a,
		window:        w,
		store:         store,
		mgr:           mgr,
		baseDir:       baseDir,
		uiEvents:      make(chan func(), 256),
		current:       initialProfile,
		usersSelected: -1,
	}
	logger.SetUICallback(func(line string) { u.addLog(line) })

	w.SetCloseIntercept(func() {
		w.Hide()
	})
	appIcon := fyne.NewStaticResource("icon", tray.IconBytes())
	a.SetIcon(appIcon)
	w.SetIcon(appIcon)

	go tray.Run(
		// show
		func() {
			u.ui(func() { w.Show(); w.RequestFocus() })
		},
		// connect
		func() {
			u.ui(func() { w.Show(); w.RequestFocus(); u.startConnect() })
		},
		// disconnect
		func() {
			u.ui(func() { u.startDisconnect() })
		},
		// quit
		func() {
			u.mgr.Disconnect()
			a.Quit()
		},
	)

	u.build()
	if u.current != nil {
		u.loadProfileToUI(u.current)
	}
	go u.pumpUIEvents()
	go u.watchTunnelEvents()

	// Автозапуск с последним профилем если настроен
	go func() {
		time.Sleep(500 * time.Millisecond)
		profiles := store.All()
		for _, p := range profiles {
			if p.AutoConnect && p.DeployOK {
				u.ui(func() {
					u.loadProfileToUI(p)
					u.startConnect()
				})
				break
			}
		}
	}()

	// Свернуть в трей если StartMinimized
	go func() {
		time.Sleep(200 * time.Millisecond)
		profiles := store.All()
		for _, p := range profiles {
			if p.StartMinimized {
				u.ui(func() { w.Hide() })
				break
			}
		}
	}()

	// Тикер батчинга лога — обновляем UI раз в 200мс вместо каждой строки
	go func() {
		ticker := time.NewTicker(200 * time.Millisecond)
		defer ticker.Stop()
		for range ticker.C {
			u.flushLog()
		}
	}()

	w.ShowAndRun()
}

// ── mainUI ────────────────────────────────────────────────────────────────────

type mainUI struct {
	app     fyne.App
	window  fyne.Window
	store   *profile.Store
	mgr     *client.Manager
	baseDir string
	current *profile.Profile

	uiEvents chan func()

	tabs *container.AppTabs

	// ── Профили ──
	profilesList *widget.List
	profileName  *widget.Entry

	// ── Серверы ──
	s1Host      *widget.Entry
	s1Port      *widget.Entry
	s1User      *widget.Entry
	s1Password  *widget.Entry

	// ── Туннель ──
	awgPortEntry     *widget.Entry
	socksPortEntry   *widget.Entry
	awgClientIP      *widget.Entry
	awgServerIP      *widget.Entry
	mtuEntry         *widget.Entry
	// tunModeSelect removed — tun2socks hardcoded
	xrayRealityPort  *widget.Entry
	domainEntry      *widget.Entry // маскировочный домен (Reality)
	xrayClientDirEntry *widget.Entry // папка с xray.exe клиента

	// Туннель — readonly info labels
	tunnelInfoPort     *widget.Label
	tunnelInfoClientIP *widget.Label
	tunnelInfoServerIP *widget.Label
	tunnelInfoMTU      *widget.Label
	tunnelInfoJunk     *widget.Label
	tunnelInfoDomain   *widget.Label
	tunnelInfoXrayDir  *widget.Label

	// AWG Junk
	jcEntry   *widget.Entry
	jminEntry *widget.Entry
	jmaxEntry *widget.Entry
	s1Entry   *widget.Entry
	s2Entry   *widget.Entry
	h1Entry   *widget.Entry
	h2Entry   *widget.Entry
	h3Entry   *widget.Entry
	h4Entry   *widget.Entry

	// ── Домены & HotSwap ──
	domainsList    *widget.List
	domainInput    *widget.Entry
	hotSwapCheck   *widget.Check
	hotSwapInterval *widget.Entry

	// ── Управление ──
	manageJcEntry     *widget.Entry
	manageJminEntry   *widget.Entry
	manageJmaxEntry   *widget.Entry
	manageS1Entry     *widget.Entry
	manageS2Entry     *widget.Entry
	manageH1Entry     *widget.Entry
	manageH2Entry     *widget.Entry
	manageH3Entry     *widget.Entry
	manageH4Entry     *widget.Entry

	// Пользователи
	usersList         *widget.List
	usersSelected     int // индекс выбранного пользователя (-1 = нет)
	usersNameEntry    *widget.Entry

	// ── Настройки ──
	autoStartCheck    *widget.Check
	autoConnectCheck  *widget.Check
	startMinimizedCheck *widget.Check

	// ── Статус ──
	connectBtn   *widget.Button
	statusLabel  *widget.Label
	awgStatus    *widget.Label
	tunStatus    *widget.Label
	trafficLabel *widget.Label

	// ── Лог ──
	logText   *widget.Entry
	logScroll *container.Scroll
	logLines []string
	logBuf   []string
	logMu    sync.Mutex
	logDirty bool // флаг — есть новые строки, нужно обновить UI

	hotSwapStop chan struct{} // закрывается при отключении для остановки HotSwap горутины
}

func (u *mainUI) ui(f func()) {
	select {
	case u.uiEvents <- f:
	default:
		go func() { u.uiEvents <- f }()
	}
}

func (u *mainUI) pumpUIEvents() {
	for f := range u.uiEvents {
		f()
	}
}

func (u *mainUI) build() {
	u.tabs = container.NewAppTabs(
		container.NewTabItemWithIcon("Профили",       theme.StorageIcon(),  u.buildProfilesTab()),
		container.NewTabItemWithIcon("Серверы",       theme.ComputerIcon(), u.buildServersTab()),
		container.NewTabItemWithIcon("Туннель",       theme.SettingsIcon(), u.buildTunnelTab()),
		container.NewTabItemWithIcon("Домены & HotSwap", theme.SearchIcon(), u.buildDomainsTab()),
		container.NewTabItemWithIcon("Управление",   theme.SettingsIcon(), u.buildManageTab()),
		container.NewTabItemWithIcon("Настройки",    theme.AccountIcon(),  u.buildSettingsTab()),
		container.NewTabItemWithIcon("Лог",          theme.DocumentIcon(), u.buildLogTab()),
	)
	u.tabs.SetTabLocation(container.TabLocationTop)

	// Статус бар
	u.statusLabel = widget.NewLabel("Отключён")
	u.awgStatus   = widget.NewLabelWithStyle("AWG: —", fyne.TextAlignLeading, fyne.TextStyle{})
	u.tunStatus   = widget.NewLabelWithStyle("TUN: —", fyne.TextAlignLeading, fyne.TextStyle{})
	u.trafficLabel = widget.NewLabelWithStyle("", fyne.TextAlignLeading, fyne.TextStyle{Monospace: true})

	u.connectBtn = widget.NewButton("⚡ Подключиться", u.startConnect)
	u.connectBtn.Importance = widget.HighImportance

	discBtn  := widget.NewButton("✕ Отключить", u.startDisconnect)
	trayBtn  := widget.NewButton("↓ Трей", func() { u.window.Hide() })

	// Kill-Switch включён по умолчанию

	statusRow := container.NewHBox(
		u.awgStatus,
		widget.NewSeparator(),
		u.tunStatus,
		widget.NewSeparator(),
		u.trafficLabel,
		widget.NewSeparator(),
		u.statusLabel,
	)
	btnRow := container.NewHBox(u.connectBtn, discBtn, trayBtn)
	bottom := container.NewVBox(widget.NewSeparator(), statusRow, btnRow)

	u.window.SetContent(container.NewBorder(nil, bottom, nil, nil, u.tabs))
}

// ── TAB: Профили ──────────────────────────────────────────────────────────────

func (u *mainUI) buildProfilesTab() fyne.CanvasObject {
	u.profilesList = widget.NewList(
		func() int { return len(u.store.All()) },
		func() fyne.CanvasObject {
			return container.NewHBox(
				widget.NewLabel(""),
				widget.NewButton("Загрузить", nil),
				widget.NewButton("Экспорт",  nil),
				widget.NewButton("Удалить",  nil),
			)
		},
		func(i widget.ListItemID, obj fyne.CanvasObject) {
			row  := obj.(*fyne.Container)
			lbl  := row.Objects[0].(*widget.Label)
			loadBtn := row.Objects[1].(*widget.Button)
			expBtn  := row.Objects[2].(*widget.Button)
			delBtn  := row.Objects[3].(*widget.Button)
			profiles := u.store.All()
			if i >= len(profiles) { return }
			p := profiles[i]
			status := "—"
			if p.DeployOK { status = "✓" }
			lbl.SetText(fmt.Sprintf("[%s] %s  %s", p.Mode, p.Name, status))
			loadBtn.OnTapped = func() { u.loadProfile(p.ID) }
			expBtn.OnTapped  = func() { u.exportProfileByID(p.ID) }
			delBtn.OnTapped  = func() { u.deleteProfileByID(p.ID) }
		},
	)

	u.profileName = widget.NewEntry()
	u.profileName.SetPlaceHolder("Название профиля")

	newBtn    := widget.NewButton("+ Новый",   func() { u.newProfile(); u.profilesList.Refresh() })
	saveBtn   := widget.NewButton("Сохранить", func() { u.saveCurrentProfile(); u.profilesList.Refresh() })
	importBtn := widget.NewButton("Импорт",    u.importProfile)

	nameRow := container.NewBorder(nil, nil, widget.NewLabel("Имя:"), nil, u.profileName)
	btns    := container.NewHBox(newBtn, saveBtn, importBtn)

	return container.NewBorder(
		container.NewVBox(nameRow, btns),
		nil, nil, nil,
		u.profilesList,
	)
}

// ── TAB: Серверы ─────────────────────────────────────────────────────────────

func (u *mainUI) buildServersTab() fyne.CanvasObject {
	field := func(ph string) *widget.Entry {
		e := widget.NewEntry()
		e.SetPlaceHolder(ph)
		return e
	}
	pwField := func(ph string) *widget.Entry {
		e := widget.NewPasswordEntry()
		e.SetPlaceHolder(ph)
		return e
	}

	u.s1Host     = field("IP адрес VPS")
	u.s1Port     = field("22")
	u.s1User     = field("root")
	u.s1Password = pwField("пароль SSH")


	testBtn   := widget.NewButton("Тест SSH",    u.testSSH)
	diagBtn   := widget.NewButton("Диагностика", u.runDiagnostics)
	deployBtn := widget.NewButton("🚀 Деплой",   u.startDeploy)
	deployBtn.Importance = widget.HighImportance

	vpsForm := container.NewVBox(
		widget.NewLabelWithStyle("VPS (сервер)", fyne.TextAlignLeading, fyne.TextStyle{Bold: true}),
		container.NewGridWithColumns(2, widget.NewLabel("Хост:"), u.s1Host),
		container.NewGridWithColumns(2, widget.NewLabel("Порт:"), u.s1Port),
		container.NewGridWithColumns(2, widget.NewLabel("Пользователь:"), u.s1User),
		container.NewGridWithColumns(2, widget.NewLabel("Пароль:"), u.s1Password),
	)

	return container.NewVScroll(container.NewVBox(
		vpsForm,
		widget.NewSeparator(),
		container.NewHBox(testBtn, diagBtn, deployBtn),
	))
}

// ── TAB: Туннель ─────────────────────────────────────────────────────────────

func (u *mainUI) buildTunnelTab() fyne.CanvasObject {
	intField := func(val int) *widget.Entry {
		e := widget.NewEntry()
		e.SetText(strconv.Itoa(val))
		return e
	}
	field := func(ph, val string) *widget.Entry {
		e := widget.NewEntry()
		e.SetPlaceHolder(ph)
		e.SetText(val)
		return e
	}

	// Поля профиля — нужны для uiToProfile/profileToUI, но не показываются в UI
	u.awgPortEntry    = field("задаётся рандомно при деплое", "")
	u.awgPortEntry.Disable()
	u.socksPortEntry  = field("1080", "1080")
	u.awgClientIP     = field("10.8.0.2", "10.8.0.2")
	u.awgServerIP     = field("10.8.0.1", "10.8.0.1")
	u.mtuEntry        = intField(1380)
	u.xrayRealityPort = field("443", "443")
	u.domainEntry     = field("www.microsoft.com", "www.microsoft.com")
	xrayDefaultDir := filepath.Join(u.baseDir, "xray")
	u.xrayClientDirEntry = widget.NewEntry()
	u.xrayClientDirEntry.SetText(xrayDefaultDir)
	u.xrayClientDirEntry.SetPlaceHolder(`C:\path\to\xray`)
	u.jcEntry   = intField(4)
	u.jminEntry = intField(50)
	u.jmaxEntry = intField(1000)
	u.s1Entry   = intField(15)
	u.s2Entry   = intField(24)
	u.h1Entry   = intField(1)
	u.h2Entry   = intField(2)
	u.h3Entry   = intField(3)
	u.h4Entry   = intField(4)

	// Readonly info labels — обновляются через refreshTunnelInfo()
	u.tunnelInfoPort     = widget.NewLabel("—")
	u.tunnelInfoClientIP = widget.NewLabel("—")
	u.tunnelInfoServerIP = widget.NewLabel("—")
	u.tunnelInfoMTU      = widget.NewLabel("—")
	u.tunnelInfoJunk     = widget.NewLabel("—")
	u.tunnelInfoDomain   = widget.NewLabel("—")
	u.tunnelInfoXrayDir  = widget.NewLabel("—")

	row := func(label string, val *widget.Label) *fyne.Container {
		lbl := widget.NewLabelWithStyle(label, fyne.TextAlignTrailing, fyne.TextStyle{Bold: true})
		return container.NewGridWithColumns(2, lbl, val)
	}

	return container.NewVScroll(container.NewVBox(
		widget.NewLabelWithStyle("AWG туннель", fyne.TextAlignLeading, fyne.TextStyle{Bold: true}),
		row("Listen Port:", u.tunnelInfoPort),
		row("Client IP:", u.tunnelInfoClientIP),
		row("Server IP:", u.tunnelInfoServerIP),
		row("MTU:", u.tunnelInfoMTU),
		widget.NewSeparator(),
		widget.NewLabelWithStyle("Obfuscation (Junk)", fyne.TextAlignLeading, fyne.TextStyle{Bold: true}),
		row("Параметры:", u.tunnelInfoJunk),
		widget.NewSeparator(),
		widget.NewLabelWithStyle("xray Reality", fyne.TextAlignLeading, fyne.TextStyle{Bold: true}),
		row("Домен:", u.tunnelInfoDomain),
		row("xray dir:", u.tunnelInfoXrayDir),
	))
}

// ── TAB: Домены & HotSwap ─────────────────────────────────────────────────────

func (u *mainUI) buildDomainsTab() fyne.CanvasObject {
	u.domainInput = widget.NewEntry()
	u.domainInput.SetPlaceHolder("Новый домен, напр. www.apple.com")
	addBtn := widget.NewButton("+ Добавить", func() {
		d := strings.TrimSpace(u.domainInput.Text)
		if d != "" {
			u.addDomain(d)
			u.domainInput.SetText("")
		}
	})

	u.hotSwapCheck = widget.NewCheck("Hot Swap (авто-смена домена)", func(v bool) {})
	u.hotSwapInterval = widget.NewEntry()
	u.hotSwapInterval.SetText("30")
	u.hotSwapInterval.SetPlaceHolder("минут")

	u.domainsList = widget.NewList(
		func() int {
			if u.current == nil { return 0 }
			return len(u.current.Domains)
		},
		func() fyne.CanvasObject {
			return container.NewHBox(
				widget.NewLabel(""),
				widget.NewButton("Активный", nil),
				widget.NewButton("Удалить",  nil),
			)
		},
		func(i widget.ListItemID, obj fyne.CanvasObject) {
			row    := obj.(*fyne.Container)
			lbl    := row.Objects[0].(*widget.Label)
			actBtn := row.Objects[1].(*widget.Button)
			delBtn := row.Objects[2].(*widget.Button)
			if u.current == nil || i >= len(u.current.Domains) { return }
			d := u.current.Domains[i]
			mark := ""
			if d == u.current.ActiveDomain { mark = " ✓" }
			lbl.SetText(d + mark)
			actBtn.OnTapped = func() {
				u.current.ActiveDomain = d
				u.domainsList.Refresh()
			}
			delBtn.OnTapped = func() { u.delDomain(d) }
		},
	)

	applyBtn := widget.NewButton("Применить домен на сервер", func() {
		u.runQuickOp(deploy.QuickOpDomain, "Применение домена")
	})

	return container.NewBorder(
		container.NewVBox(
			container.NewBorder(nil, nil, nil, addBtn, u.domainInput),
			widget.NewSeparator(),
			container.NewHBox(
				u.hotSwapCheck,
				widget.NewLabel("Интервал (мин):"),
				u.hotSwapInterval,
			),
			applyBtn,
			widget.NewSeparator(),
		),
		nil, nil, nil,
		u.domainsList,
	)
}

// ── TAB: Управление ───────────────────────────────────────────────────────────

func (u *mainUI) buildManageTab() fyne.CanvasObject {
	// ── Пользователи ─────────────────────────────────────────────────────────
	u.usersNameEntry = widget.NewEntry()
	u.usersNameEntry.SetPlaceHolder("Имя пользователя (напр. Брат)")

	u.usersList = widget.NewList(
		func() int {
			if u.current == nil { return 0 }
			return len(u.current.ExtraUsers)
		},
		func() fyne.CanvasObject {
			return widget.NewLabel("template")
		},
		func(id widget.ListItemID, obj fyne.CanvasObject) {
			if u.current == nil || id >= len(u.current.ExtraUsers) { return }
			usr := u.current.ExtraUsers[id]
			obj.(*widget.Label).SetText(fmt.Sprintf("%s  [%s]", usr.Name, usr.AWGClientIP))
		},
	)
	u.usersList.OnSelected = func(id widget.ListItemID) {
		u.usersSelected = id
	}
	u.usersList.OnUnselected = func(_ widget.ListItemID) {
		u.usersSelected = -1
	}

	addUserBtn := widget.NewButton("Добавить", func() {
		name := strings.TrimSpace(u.usersNameEntry.Text)
		if name == "" {
			dialog.ShowError(errors.New("введите имя пользователя"), u.window)
			return
		}
		if u.current == nil || !u.current.DeployOK {
			dialog.ShowError(errors.New("профиль не задеплоен"), u.window)
			return
		}
		p := u.current.Clone()
		go func() {
			u.ui(func() { u.addLog("[Users] Добавляем пользователя: " + name) })
			user, err := deploy.AddServerUser(p, name, func(msg string) {
				u.ui(func() { u.addLog("[Users] " + msg) })
			})
			if err != nil {
				u.ui(func() {
					dialog.ShowError(fmt.Errorf("ошибка: %v", err), u.window)
				})
				return
			}
			u.ui(func() {
				u.current.ExtraUsers = append(u.current.ExtraUsers, *user)
				_ = u.store.Save(u.current)
				u.usersNameEntry.SetText("")
				u.usersList.Refresh()
				u.addLog(fmt.Sprintf("[Users] ✓ %s добавлен (%s)", user.Name, user.AWGClientIP))
			})
		}()
	})

	delUserBtn := widget.NewButton("Удалить", func() {
		if u.usersSelected < 0 || u.current == nil || u.usersSelected >= len(u.current.ExtraUsers) {
			dialog.ShowError(errors.New("выберите пользователя из списка"), u.window)
			return
		}
		usr := u.current.ExtraUsers[u.usersSelected]
		dialog.ShowConfirm("Удалить пользователя?",
			fmt.Sprintf("Удалить %s (%s) с сервера?", usr.Name, usr.AWGClientIP),
			func(ok bool) {
				if !ok { return }
				p := u.current.Clone()
				userID := usr.ID
				idx := u.usersSelected
				go func() {
					u.ui(func() { u.addLog("[Users] Удаляем: " + usr.Name) })
					err := deploy.RemoveServerUser(p, userID, func(msg string) {
						u.ui(func() { u.addLog("[Users] " + msg) })
					})
					u.ui(func() {
						if err != nil {
							dialog.ShowError(fmt.Errorf("ошибка: %v", err), u.window)
							return
						}
						users := u.current.ExtraUsers
						u.current.ExtraUsers = append(users[:idx], users[idx+1:]...)
						_ = u.store.Save(u.current)
						u.usersSelected = -1
						u.usersList.UnselectAll()
						u.usersList.Refresh()
						u.addLog("[Users] ✓ Пользователь удалён")
					})
				}()
			}, u.window)
	})

	exportUserBtn := widget.NewButton("Экспорт конфига", func() {
		if u.usersSelected < 0 || u.current == nil || u.usersSelected >= len(u.current.ExtraUsers) {
			dialog.ShowError(errors.New("выберите пользователя из списка"), u.window)
			return
		}
		usr := u.current.ExtraUsers[u.usersSelected]
		exportP := u.current.CloneForUser(usr)
		// Регенерируем AWG клиентский конфиг с ключами этого пользователя
		junk := payload.AWGJunkParams{
			Jc: u.current.AWGJc, Jmin: u.current.AWGJmin, Jmax: u.current.AWGJmax,
			S1: u.current.AWGS1, S2: u.current.AWGS2,
			H1: u.current.AWGH1, H2: u.current.AWGH2, H3: u.current.AWGH3, H4: u.current.AWGH4,
		}
		exportP.ClientAWGConfig = payload.GenerateClientAWGConfig(
			usr.AWGClientPrivKey, u.current.AWGServerPubKey,
			usr.AWGClientIP, u.current.S1Host, u.current.AWGListenPort,
			u.current.MTU, junk,
		)
		exportP.XrayClientCfg = payload.GenerateXrayClientConfig(
			u.current.AWGServerIP, u.current.XrayRealityPort,
			usr.XrayUUID, u.current.XrayPubKey, u.current.XrayShortID,
			u.current.ActiveDomain, u.current.XraySocksPort,
		)
		raw, merr := json.Marshal(exportP)
		if merr != nil {
			dialog.ShowError(merr, u.window)
			return
		}
		data, err := vcrypto.Encrypt(raw, usr.Name)
		if err != nil {
			data = raw
		}
		savePath := filepath.Join(u.baseDir, usr.Name+".vans")
		if werr := os.WriteFile(savePath, data, 0600); werr != nil {
			dialog.ShowError(werr, u.window)
			return
		}
		dialog.ShowInformation("Экспорт готов",
			fmt.Sprintf("Файл сохранён:\n%s\n\nПароль для импорта: %s", savePath, usr.Name),
			u.window)
	})

	// AWG Junk
	intEntry := func(val int) *widget.Entry {
		e := widget.NewEntry()
		e.SetText(strconv.Itoa(val))
		return e
	}
	u.manageJcEntry   = intEntry(4)
	u.manageJminEntry = intEntry(50)
	u.manageJmaxEntry = intEntry(1000)
	u.manageS1Entry   = intEntry(15)
	u.manageS2Entry   = intEntry(24)
	u.manageH1Entry   = intEntry(1)
	u.manageH2Entry   = intEntry(2)
	u.manageH3Entry   = intEntry(3)
	u.manageH4Entry   = intEntry(4)

	junkBtn := widget.NewButton("Применить Junk параметры на сервер", func() {
		u.applyJunkFromManageFields()
		// Синхронизируем junk поля на вкладку Туннель
		u.jcEntry.SetText(u.manageJcEntry.Text)
		u.jminEntry.SetText(u.manageJminEntry.Text)
		u.jmaxEntry.SetText(u.manageJmaxEntry.Text)
		u.s1Entry.SetText(u.manageS1Entry.Text)
		u.s2Entry.SetText(u.manageS2Entry.Text)
		u.h1Entry.SetText(u.manageH1Entry.Text)
		u.h2Entry.SetText(u.manageH2Entry.Text)
		u.h3Entry.SetText(u.manageH3Entry.Text)
		u.h4Entry.SetText(u.manageH4Entry.Text)

		if u.current != nil {
			// Пересоздаём клиентский AWG конфиг с новыми junk параметрами
			junk := payload.AWGJunkParams{
				Jc: u.current.AWGJc, Jmin: u.current.AWGJmin, Jmax: u.current.AWGJmax,
				S1: u.current.AWGS1, S2: u.current.AWGS2,
				H1: u.current.AWGH1, H2: u.current.AWGH2, H3: u.current.AWGH3, H4: u.current.AWGH4,
			}
			u.current.ClientAWGConfig = payload.GenerateClientAWGConfig(
				u.current.AWGClientPrivKey, u.current.AWGServerPubKey,
				u.current.AWGClientIP, u.current.S1Host, u.current.AWGListenPort,
				u.current.MTU, junk,
			)
			_ = u.store.Save(u.current)
		}
		u.runQuickOp(deploy.QuickOpAWGJunk, "Обновление AWG Junk")
	})

	awgKeysBtn := widget.NewButton("Пересоздать AWG ключи", func() {
		dialog.ShowConfirm("Пересоздать AWG ключи?",
			"Старые ключи будут удалены. Клиентский конфиг обновится автоматически.",
			func(ok bool) {
				if !ok { return }
				u.runRegenerateAWGKeys()
			}, u.window)
	})

	return container.NewVScroll(container.NewVBox(
		widget.NewSeparator(),
		widget.NewLabelWithStyle("Пользователи туннеля", fyne.TextAlignLeading, fyne.TextStyle{Bold: true}),
		container.NewBorder(nil, nil, nil, nil, u.usersList),
		container.NewGridWithColumns(2,
			u.usersNameEntry,
			addUserBtn,
		),
		container.NewGridWithColumns(2,
			delUserBtn,
			exportUserBtn,
		),
		widget.NewSeparator(),
		widget.NewLabelWithStyle("AWG Junk параметры", fyne.TextAlignLeading, fyne.TextStyle{Bold: true}),
		container.NewGridWithColumns(4,
			widget.NewLabel("Jc:"), u.manageJcEntry,
			widget.NewLabel("Jmin:"), u.manageJminEntry,
		),
		container.NewGridWithColumns(4,
			widget.NewLabel("Jmax:"), u.manageJmaxEntry,
			widget.NewLabel("S1:"), u.manageS1Entry,
		),
		container.NewGridWithColumns(4,
			widget.NewLabel("S2:"), u.manageS2Entry,
			widget.NewLabel("H1:"), u.manageH1Entry,
		),
		container.NewGridWithColumns(4,
			widget.NewLabel("H2:"), u.manageH2Entry,
			widget.NewLabel("H3:"), u.manageH3Entry,
		),
		container.NewGridWithColumns(4,
			widget.NewLabel("H4:"), u.manageH4Entry,
			widget.NewLabel(""), widget.NewLabel(""),
		),
		junkBtn,
		widget.NewSeparator(),
		widget.NewLabelWithStyle("AWG ключи", fyne.TextAlignLeading, fyne.TextStyle{Bold: true}),
		awgKeysBtn,
		widget.NewSeparator(),
		widget.NewLabelWithStyle("Описание операций", fyne.TextAlignLeading, fyne.TextStyle{Bold: true}),
		widget.NewLabel("• AWG Junk: меняет obfuscation параметры (нужно обновить клиентский конфиг)"),
		widget.NewLabel("• AWG ключи: пересоздаёт ключи, профиль обновляется автоматически"),
	))
}

// ── TAB: Настройки ────────────────────────────────────────────────────────────

func (u *mainUI) buildSettingsTab() fyne.CanvasObject {
	u.autoStartCheck      = widget.NewCheck("Запускать Vanus с Windows", func(v bool) {
		u.applyAutoStart(v)
	})
	u.autoConnectCheck    = widget.NewCheck("Автоподключение при запуске", nil)
	u.startMinimizedCheck = widget.NewCheck("Запускать свёрнутым в трей", nil)
	u.autoStartCheck.SetChecked(u.isAutoStartEnabled())

	openDirBtn := widget.NewButton("Открыть папку программы", func() {
		if runtime.GOOS == "windows" {
			exec.Command("explorer", u.baseDir).Start()
		}
	})

	return container.NewVScroll(container.NewVBox(
		widget.NewLabelWithStyle("Автозапуск", fyne.TextAlignLeading, fyne.TextStyle{Bold: true}),
		u.autoStartCheck,
		u.autoConnectCheck,
		u.startMinimizedCheck,
		widget.NewSeparator(),
		widget.NewLabelWithStyle("Бинарники", fyne.TextAlignLeading, fyne.TextStyle{Bold: true}),
		widget.NewLabel("Vanus_Scrutator\\awg\\  → amneziawg.exe, wintun.dll"),
		widget.NewLabel("Vanus_Scrutator\\tun\\  → tun2socks.exe, wintun.dll"),
		widget.NewLabel("Vanus_Scrutator\\xray\\ → xray.exe (клиент, скачать отдельно)"),
		container.NewGridWithColumns(2,
			widget.NewLabel("Папка xray клиента:"),
			u.xrayClientDirEntry,
		),
		widget.NewSeparator(),
		openDirBtn,
		widget.NewSeparator(),
		widget.NewLabelWithStyle("О программе", fyne.TextAlignLeading, fyne.TextStyle{Bold: true}),
		widget.NewLabel("Vanus Scrutator — orchestrator для AWG + xray VPN"),
		widget.NewLabel("AWG (obfuscated UDP) → xray SOCKS5 внутри туннеля → Интернет"),
	))
}

// ── TAB: Лог ─────────────────────────────────────────────────────────────────

func (u *mainUI) buildLogTab() fyne.CanvasObject {
	u.logText = widget.NewMultiLineEntry()
	u.logText.Wrapping = fyne.TextWrapWord
	u.logText.Disable()

	clearBtn  := widget.NewButton("Очистить", func() {
		u.logLines = nil
		u.logText.SetText("")
	})
	copyBtn := widget.NewButton("Копировать", func() {
		u.window.Clipboard().SetContent(u.logText.Text)
	})
	openBtn := widget.NewButton("Открыть файл", func() {
		logPath := logger.LogFilePath()
		if logPath != "" && runtime.GOOS == "windows" {
			exec.Command("notepad", logPath).Start()
		}
	})

	u.logScroll = container.NewScroll(u.logText)
	return container.NewBorder(
		nil,
		container.NewHBox(clearBtn, copyBtn, openBtn),
		nil, nil,
		u.logScroll,
	)
}

// ── Deploy ────────────────────────────────────────────────────────────────────

func (u *mainUI) startDeploy() {
	u.saveCurrentProfile()
	if u.current == nil || u.current.S1Host == "" {
		dialog.ShowError(fmt.Errorf("заполните адрес VPS1"), u.window)
		return
	}

	// Переключаемся на вкладку Лог — весь прогресс будет там
	u.tabs.SelectIndex(6) // Лог — последняя вкладка

	p := u.current.Clone()

	dlog := func(format string, args ...interface{}) {
		msg := fmt.Sprintf(format, args...)
		logger.Log(msg)
		u.ui(func() { u.addLog(msg) })
	}

	disableBtn(u.connectBtn)
	dlog("════════════════════════════════════════")
	dlog("🚀 ДЕПЛОЙ НАЧАТ")
	dlog("  VPS:     %s:%s (user: %s)", p.S1Host, p.S1Port, p.S1User)
	dlog("  MTU:    %d", p.MTU)
	dlog("════════════════════════════════════════")

	go func() {
		defer func() {
			if r := recover(); r != nil {
				logger.Errorf("[Deploy] PANIC: %v", r)
				u.ui(func() {
					enableBtn(u.connectBtn)
					dlog("════════════════════════════════════════")
					dlog("💥 КРИТИЧЕСКАЯ ОШИБКА ДЕПЛОЯ: %v", r)
					dlog("════════════════════════════════════════")
					dialog.ShowError(fmt.Errorf("критическая ошибка — подробности в Лог"), u.window)
				})
			}
		}()
		result, err := deploy.Deploy(p, func(msg string) {
			u.ui(func() { u.addLog("  " + msg) })
		})
		u.ui(func() {
			enableBtn(u.connectBtn)
			if err != nil {
				dlog("════════════════════════════════════════")
				dlog("❌ ДЕПЛОЙ ПРОВАЛИЛСЯ")
				dlog("%v", err)
				dlog("════════════════════════════════════════")
				dialog.ShowError(fmt.Errorf("деплой провалился — подробности в Лог"), u.window)
				return
			}
			// Обновляем профиль
			result.Name = u.profileName.Text
			if result.Name == "" {
				result.Name = fmt.Sprintf("VPS-%s", result.S1Host)
			}
			if u.current.ID != "" {
				result.ID = u.current.ID
			}
			u.current = result
			u.loadProfileToUI(result)
			if err2 := u.store.Save(result); err2 != nil {
				dlog("❌ Сохранение профиля: %v", err2)
			}
			u.profilesList.Refresh()
			dlog("════════════════════════════════════════")
			dlog("✅ ДЕПЛОЙ ЗАВЕРШЁН")
			dlog("  AWG порт:  %s", result.AWGListenPort)
			dlog("  SOCKS5:    %s:%s", result.AWGServerIP, result.XraySocksPort)
			dlog("  Профиль:   %s (сохранён)", result.Name)
			dlog("════════════════════════════════════════")
		})
	}()
}

// ── Connect / Disconnect ──────────────────────────────────────────────────────

func (u *mainUI) startConnect() {
	if u.current == nil || !u.current.DeployOK {
		dialog.ShowError(fmt.Errorf("сначала выполните деплой"), u.window)
		return
	}
	if u.current.ClientAWGConfig == "" {
		dialog.ShowError(fmt.Errorf("нет клиентского AWG конфига — выполните деплой"), u.window)
		return
	}

	// Перегенерируем xray client config из актуальных ключей профиля при каждом коннекте
	// XrayClientCfg в профиле может быть устаревшим (старый деплой)
	logger.Logf("[Connect] xray keys: pub=%s... shortID=%s uuid=%s...",
		shortStr(u.current.XrayPubKey, 12), u.current.XrayShortID, shortStr(u.current.XrayUUID, 8))
	xrayCfg := payload.GenerateXrayClientConfig(
		u.current.AWGServerIP,
		u.current.XrayRealityPort,
		u.current.XrayUUID,
		u.current.XrayPubKey,
		u.current.XrayShortID,
		u.current.ActiveDomain,
		"1080",
	)
	p := client.ConnectParams{
		VPS1IP:          u.current.S1Host,
		AWGListenPort:   u.current.AWGListenPort,
		AWGClientConfig: u.current.ClientAWGConfig,
		AWGClientIP:     u.current.AWGClientIP,
		AWGServerIP:     u.current.AWGServerIP,
		XraySocksPort:   "1080",
		XrayClientDir:   u.xrayClientDirEntry.Text,
		XrayClientCfg:   xrayCfg,
		TunMode:         "tun2socks",
		TunAddrCIDR:     u.current.TunAddrCIDR,
		MTU:             u.current.MTU,
	}
	if p.XrayClientDir == "" {
		p.XrayClientDir = filepath.Join(u.baseDir, "xray")
	}
	if p.TunMode == "" {
		p.TunMode = "tun2socks"
	}
	if p.MTU == 0 {
		p.MTU = 1380
	}

	disableBtn(u.connectBtn)
	if u.current != nil && u.current.ID != "" {
		u.store.TouchLastUsed(u.current.ID)
	}
	u.mgr.Connect(p)
}

func (u *mainUI) startDisconnect() {
	go func() {
		u.mgr.Disconnect()
	}()
}

// ── Watch events ──────────────────────────────────────────────────────────────

func (u *mainUI) watchTunnelEvents() {
	heartbeat := false
	for ev := range u.mgr.Events {
		ev := ev
		// Тик трафика — мигаем стрелками (heartbeat)
		if ev.Traffic != nil {
			heartbeat = !heartbeat
			hb := heartbeat
			u.ui(func() {
				if hb {
					u.trafficLabel.SetText("↑↓")
				} else {
					u.trafficLabel.SetText("· ·")
				}
			})
			continue
		}
		u.ui(func() {
			u.setTunnelStatus(ev.State, ev.Message)
		})
	}
}

func (u *mainUI) setTunnelStatus(state client.State, msg string) {
	u.statusLabel.SetText(state.String())
	switch state {
	case client.StateConnected:
		u.awgStatus.SetText("AWG: ✓")
		u.tunStatus.SetText("TUN: ✓")
		enableBtn(u.connectBtn)
		u.connectBtn.SetText("✓ Подключён")
		u.connectBtn.Importance = widget.SuccessImportance
		go tray.SetConnected(true)
		u.startHotSwap()
	case client.StateConnecting:
		u.awgStatus.SetText("AWG: ...")
		u.tunStatus.SetText("TUN: ...")
		disableBtn(u.connectBtn)
		u.connectBtn.SetText("Подключение...")
	case client.StateDisconnected:
		u.stopHotSwap()
		u.awgStatus.SetText("AWG: —")
		u.tunStatus.SetText("TUN: —")
		u.trafficLabel.SetText("")
		enableBtn(u.connectBtn)
		u.connectBtn.SetText("⚡ Подключиться")
		u.connectBtn.Importance = widget.HighImportance
		go tray.SetConnected(false)
	case client.StateError:
		u.stopHotSwap()
		u.awgStatus.SetText("AWG: ✗")
		u.tunStatus.SetText("TUN: ✗")
		u.trafficLabel.SetText("")
		enableBtn(u.connectBtn)
		u.connectBtn.SetText("⚡ Подключиться")
		u.connectBtn.Importance = widget.HighImportance
		go tray.SetConnected(false)
		dialog.ShowError(fmt.Errorf("ошибка туннеля:\n%s", msg), u.window)
	}
	u.statusLabel.Refresh()
	u.awgStatus.Refresh()
	u.tunStatus.Refresh()
}

// ── Quick Ops ─────────────────────────────────────────────────────────────────

func (u *mainUI) runQuickOp(op deploy.QuickOp, name string) {
	if u.current == nil || u.current.S1Host == "" {
		dialog.ShowError(fmt.Errorf("профиль не загружен"), u.window)
		return
	}
	p := u.current.Clone()
	progress := dialog.NewProgressInfinite(name, "Выполняется...", u.window)
	progress.Show()
	go func() {
		newCfg, err := deploy.QuickUpdate(p, op, func(msg string) {
			u.ui(func() { u.addLog("[QuickOp] " + msg) })
		})
		u.ui(func() {
			progress.Hide()
			if err != nil {
				dialog.ShowError(fmt.Errorf("%s: %w", name, err), u.window)
				return
			}
			// Если перегенерирован клиентский xray конфиг — сохраняем в профиль и на диск
			if newCfg != "" && u.current != nil {
				u.current.XrayClientCfg = newCfg
				_ = u.store.Save(u.current)
				// Записываем config.json на диск чтобы при следующем подключении использовался новый
				xrayDir := u.current.XrayClientDir
				if xrayDir == "" {
					xrayDir = filepath.Join(u.baseDir, "xray")
				}
				cfgPath := filepath.Join(xrayDir, "config.json")
				if werr := os.WriteFile(cfgPath, []byte(newCfg), 0600); werr != nil {
					u.addLog("[QuickOp] ⚠ не удалось записать xray config.json: " + werr.Error())
				} else {
					u.addLog("[QuickOp] ✓ xray config.json обновлён")
				}
			}
			dialog.ShowInformation(name, "✓ Выполнено", u.window)
		})
	}()
}

func (u *mainUI) runRegenerateAWGKeys() {
	if u.current == nil {
		return
	}
	p := u.current.Clone()
	progress := dialog.NewProgressInfinite("AWG ключи", "Пересоздание ключей...", u.window)
	progress.Show()
	go func() {
		res, err := deploy.RegenerateAWGKeys(p, func(msg string) {
			u.ui(func() { u.addLog("[AWG-Keys] " + msg) })
		})
		u.ui(func() {
			progress.Hide()
			if err != nil {
				dialog.ShowError(err, u.window)
				return
			}
			// Обновляем ключи в профиле
			u.current.AWGServerPrivKey = res.ServerPriv
			u.current.AWGServerPubKey  = res.ServerPub
			u.current.AWGClientPrivKey = res.ClientPriv
			u.current.AWGClientPubKey  = res.ClientPub
			// Пересоздаём клиентский конфиг
			junk := payload.AWGJunkParams{
				Jc: u.current.AWGJc, Jmin: u.current.AWGJmin, Jmax: u.current.AWGJmax,
				S1: u.current.AWGS1, S2: u.current.AWGS2,
				H1: u.current.AWGH1, H2: u.current.AWGH2, H3: u.current.AWGH3, H4: u.current.AWGH4,
			}
			u.current.ClientAWGConfig = payload.GenerateClientAWGConfig(
				res.ClientPriv, res.ServerPub,
				u.current.AWGClientIP, u.current.S1Host, u.current.AWGListenPort,
				u.current.MTU, junk,
			)
			_ = u.store.Save(u.current)
			dialog.ShowInformation("AWG ключи", "✓ Ключи пересозданы, профиль обновлён", u.window)
		})
	}()
}

func (u *mainUI) applyJunkFromManageFields() {
	if u.current == nil {
		return
	}
	pi := func(e *widget.Entry, def int) int {
		v, err := strconv.Atoi(strings.TrimSpace(e.Text))
		if err != nil { return def }
		return v
	}
	u.current.AWGJc   = pi(u.manageJcEntry, 4)
	u.current.AWGJmin = pi(u.manageJminEntry, 50)
	u.current.AWGJmax = pi(u.manageJmaxEntry, 1000)
	u.current.AWGS1   = pi(u.manageS1Entry, 15)
	u.current.AWGS2   = pi(u.manageS2Entry, 24)
	u.current.AWGH1   = pi(u.manageH1Entry, 1)
	u.current.AWGH2   = pi(u.manageH2Entry, 2)
	u.current.AWGH3   = pi(u.manageH3Entry, 3)
	u.current.AWGH4   = pi(u.manageH4Entry, 4)
}

// ── Profile CRUD ──────────────────────────────────────────────────────────────

func (u *mainUI) newProfile() {
	u.current = profile.DefaultProfile()
	u.loadProfileToUI(u.current)
	u.profileName.SetText("")
}

func (u *mainUI) saveCurrentProfile() {
	if u.current == nil {
		u.current = profile.DefaultProfile()
	}
	u.uiToProfile(u.current)
	u.current.Name = u.profileName.Text
	if u.current.Name == "" {
		u.current.Name = fmt.Sprintf("VPS-%s", u.current.S1Host)
	}
	if err := u.store.Save(u.current); err != nil {
		dialog.ShowError(fmt.Errorf("save: %w", err), u.window)
	}
	u.profilesList.Refresh()
}

func (u *mainUI) loadProfile(id string) {
	p, ok := u.store.Get(id)
	if !ok {
		return
	}
	u.current = p
	u.loadProfileToUI(p)
}

func (u *mainUI) exportProfileByID(id string) {
	data, err := u.store.Export(id)
	if err != nil {
		dialog.ShowError(err, u.window)
		return
	}

	// Спрашиваем пароль для шифрования
	pwdEntry := widget.NewPasswordEntry()
	pwdEntry.SetPlaceHolder("Пароль для защиты файла")
	pwd2Entry := widget.NewPasswordEntry()
	pwd2Entry.SetPlaceHolder("Повторите пароль")

	dialog.NewForm("Экспорт профиля", "Экспортировать", "Отмена",
		[]*widget.FormItem{
			widget.NewFormItem("Пароль:", pwdEntry),
			widget.NewFormItem("Повтор:", pwd2Entry),
		},
		func(ok bool) {
			if !ok { return }
			pwd := pwdEntry.Text
			if pwd == "" {
				dialog.ShowError(fmt.Errorf("пароль не может быть пустым"), u.window)
				return
			}
			if pwd != pwd2Entry.Text {
				dialog.ShowError(fmt.Errorf("пароли не совпадают"), u.window)
				return
			}
			encrypted, err := vcrypto.Encrypt(data, pwd)
			if err != nil {
				dialog.ShowError(err, u.window)
				return
			}
			dlg := dialog.NewFileSave(func(f fyne.URIWriteCloser, err error) {
				if err != nil || f == nil { return }
				defer f.Close()
				f.Write(encrypted)
			}, u.window)
			dlg.SetFileName("vanus_profile.vans")
			dlg.Show()
		}, u.window).Show()
}

func (u *mainUI) importProfile() {
	dlg := dialog.NewFileOpen(func(f fyne.URIReadCloser, err error) {
		if err != nil || f == nil { return }
		defer f.Close()
		data, err := os.ReadFile(f.URI().Path())
		if err != nil {
			dialog.ShowError(err, u.window)
			return
		}

		// Если файл зашифрован — спрашиваем пароль
		if vcrypto.IsEncrypted(data) {
			pwdEntry := widget.NewPasswordEntry()
			pwdEntry.SetPlaceHolder("Пароль от файла")
			dialog.NewForm("Импорт профиля", "Импортировать", "Отмена",
				[]*widget.FormItem{
					widget.NewFormItem("Пароль:", pwdEntry),
				},
				func(ok bool) {
					if !ok { return }
					decrypted, err := vcrypto.Decrypt(data, pwdEntry.Text)
					if err != nil {
						if errors.Is(err, vcrypto.ErrWrongPassword) {
							dialog.ShowError(fmt.Errorf("неверный пароль"), u.window)
						} else {
							dialog.ShowError(err, u.window)
						}
						return
					}
					u.doImport(decrypted)
				}, u.window).Show()
		} else {
			u.doImport(data)
		}
	}, u.window)
	dlg.Show()
}

func (u *mainUI) doImport(data []byte) {
	p, err := u.store.Import(data)
	if err != nil {
		dialog.ShowError(err, u.window)
		return
	}
	u.current = p
	u.loadProfileToUI(p)
	u.profilesList.Refresh()
	dialog.ShowInformation("Готово", fmt.Sprintf("Профиль '%s' импортирован", p.Name), u.window)
}

func (u *mainUI) deleteProfileByID(id string) {
	dialog.ShowConfirm("Удалить профиль?", "Это действие нельзя отменить.", func(ok bool) {
		if !ok { return }
		_ = u.store.Delete(id)
		u.profilesList.Refresh()
	}, u.window)
}

// ── Profile ↔ UI ──────────────────────────────────────────────────────────────

func (u *mainUI) loadProfileToUI(p *profile.Profile) {
	if p == nil { return }
	u.profileName.SetText(p.Name)
	u.s1Host.SetText(p.S1Host)
	u.s1Port.SetText(p.S1Port)
	u.s1User.SetText(p.S1User)
	u.s1Password.SetText(p.S1Password)

	u.awgPortEntry.SetText(p.AWGListenPort)
	u.socksPortEntry.SetText("1080")
	u.awgClientIP.SetText(p.AWGClientIP)
	u.awgServerIP.SetText(p.AWGServerIP)
	if p.MTU > 0 { u.mtuEntry.SetText(strconv.Itoa(p.MTU)) }
	u.xrayRealityPort.SetText(p.XrayRealityPort)
	u.domainEntry.SetText(p.ActiveDomain)
	u.xrayClientDirEntry.SetText(u.resolveXrayDir(p.XrayClientDir))

	setInt := func(e *widget.Entry, v, def int) {
		if v == 0 { v = def }
		e.SetText(strconv.Itoa(v))
	}
	setInt(u.jcEntry, p.AWGJc, 4)
	setInt(u.jminEntry, p.AWGJmin, 50)
	setInt(u.jmaxEntry, p.AWGJmax, 1000)
	setInt(u.s1Entry, p.AWGS1, 15)
	setInt(u.s2Entry, p.AWGS2, 24)
	setInt(u.h1Entry, p.AWGH1, 1)
	setInt(u.h2Entry, p.AWGH2, 2)
	setInt(u.h3Entry, p.AWGH3, 3)
	setInt(u.h4Entry, p.AWGH4, 4)

	u.refreshTunnelInfo(p)

	// Управление
	setInt(u.manageJcEntry, p.AWGJc, 4)
	setInt(u.manageJminEntry, p.AWGJmin, 50)
	setInt(u.manageJmaxEntry, p.AWGJmax, 1000)
	setInt(u.manageS1Entry, p.AWGS1, 15)
	setInt(u.manageS2Entry, p.AWGS2, 24)
	setInt(u.manageH1Entry, p.AWGH1, 1)
	setInt(u.manageH2Entry, p.AWGH2, 2)
	setInt(u.manageH3Entry, p.AWGH3, 3)
	setInt(u.manageH4Entry, p.AWGH4, 4)

	// Настройки
	u.autoConnectCheck.SetChecked(p.AutoConnect)
	u.startMinimizedCheck.SetChecked(p.StartMinimized)

	if u.domainsList != nil { u.domainsList.Refresh() }
}

func (u *mainUI) uiToProfile(p *profile.Profile) {
	p.S1Host      = u.s1Host.Text
	p.S1Port      = u.s1Port.Text
	p.S1User      = u.s1User.Text
	p.S1Password  = u.s1Password.Text

	p.AWGListenPort  = u.awgPortEntry.Text
	p.XraySocksPort  = "1080"
	p.AWGClientIP    = u.awgClientIP.Text
	p.AWGServerIP    = u.awgServerIP.Text
	p.XrayRealityPort = u.xrayRealityPort.Text
	p.ActiveDomain   = u.domainEntry.Text
	p.TunMode        = "tun2socks"
	xdir := u.xrayClientDirEntry.Text
	if rel, err := filepath.Rel(u.baseDir, xdir); err == nil && !strings.HasPrefix(rel, "..") {
		p.XrayClientDir = rel // сохраняем относительный путь (например "xray")
	} else {
		p.XrayClientDir = xdir
	}

	pi := func(e *widget.Entry, def int) int {
		v, err := strconv.Atoi(strings.TrimSpace(e.Text))
		if err != nil { return def }
		return v
	}
	p.MTU     = pi(u.mtuEntry, 1380)
	p.AWGJc   = pi(u.jcEntry, 4)
	p.AWGJmin = pi(u.jminEntry, 50)
	p.AWGJmax = pi(u.jmaxEntry, 1000)
	p.AWGS1   = pi(u.s1Entry, 15)
	p.AWGS2   = pi(u.s2Entry, 24)
	p.AWGH1   = pi(u.h1Entry, 1)
	p.AWGH2   = pi(u.h2Entry, 2)
	p.AWGH3   = pi(u.h3Entry, 3)
	p.AWGH4   = pi(u.h4Entry, 4)

	p.AutoConnect    = u.autoConnectCheck.Checked
	p.StartMinimized = u.startMinimizedCheck.Checked
}

// resolveXrayDir возвращает абсолютный путь к папке xray.
// Относительный путь разрешается относительно baseDir (папки exe).
// Абсолютный путь, в котором нет xray.exe, заменяется на baseDir/basename.
func (u *mainUI) resolveXrayDir(xdir string) string {
	if xdir == "" {
		return filepath.Join(u.baseDir, "xray")
	}
	if !filepath.IsAbs(xdir) {
		return filepath.Join(u.baseDir, xdir)
	}
	if _, err := os.Stat(filepath.Join(xdir, "xray.exe")); err == nil {
		return xdir
	}
	return filepath.Join(u.baseDir, filepath.Base(xdir))
}

// ── Domains ───────────────────────────────────────────────────────────────────

func (u *mainUI) addDomain(d string) {
	if u.current == nil { return }
	for _, existing := range u.current.Domains {
		if existing == d { return }
	}
	u.current.Domains = append(u.current.Domains, d)
	if u.current.ActiveDomain == "" {
		u.current.ActiveDomain = d
	}
	u.domainsList.Refresh()
}

func (u *mainUI) delDomain(d string) {
	if u.current == nil { return }
	var newList []string
	for _, existing := range u.current.Domains {
		if existing != d { newList = append(newList, existing) }
	}
	u.current.Domains = newList
	if u.current.ActiveDomain == d && len(newList) > 0 {
		u.current.ActiveDomain = newList[0]
	}
	u.domainsList.Refresh()
}

// ── SSH Test / Diagnostics ────────────────────────────────────────────────────

func (u *mainUI) testSSH() {
	if u.current == nil || u.current.S1Host == "" {
		dialog.ShowError(fmt.Errorf("заполните адрес VPS1"), u.window)
		return
	}
	progress := dialog.NewProgressInfinite("SSH тест", "Подключение...", u.window)
	progress.Show()
	host := u.s1Host.Text
	port := u.s1Port.Text
	user := u.s1User.Text
	pass := u.s1Password.Text
	go func() {
		from := "github.com/yourorg/vanus-scrutator/internal/ssh"
		_ = from
		// Простой тест через SSH пакет
		out, err := sshTest(host, port, user, pass)
		u.ui(func() {
			progress.Hide()
			if err != nil {
				dialog.ShowError(fmt.Errorf("SSH failed:\n%w", err), u.window)
				return
			}
			dialog.ShowInformation("SSH тест", "✓ Соединение успешно\n"+out, u.window)
		})
	}()
}

func (u *mainUI) runDiagnostics() {
	progress := dialog.NewProgressInfinite("Диагностика", "Сбор информации...", u.window)
	progress.Show()
	go func() {
		var sb strings.Builder
		// Шлюз
		gw, err := routing.ParseGateway()
		if err != nil {
			sb.WriteString("Gateway: ERROR: " + err.Error() + "\n")
		} else {
			sb.WriteString(fmt.Sprintf("Gateway: %s  Iface: %s  IP: %s\n", gw.Gateway, gw.Interface, gw.LocalIP))
		}
		// Маршруты
		out, _ := exec.Command("route", "print").CombinedOutput()
		sb.WriteString("\nRoutes:\n")
		for _, line := range strings.Split(string(out), "\n") {
			if strings.Contains(line, "0.0.0.0") || strings.Contains(line, "10.8.") || strings.Contains(line, "10.9.") {
				sb.WriteString("  " + strings.TrimSpace(line) + "\n")
			}
		}
		// AWG статус
		awgExe := filepath.Join(u.baseDir, "awg", "amneziawg.exe")
		if _, statErr := os.Stat(awgExe); statErr == nil {
			sb.WriteString("\nAWG binary: found\n")
		} else {
			sb.WriteString("\nAWG binary: NOT FOUND\n")
		}
		// tun2socks статус
		tunExe := filepath.Join(u.baseDir, "tun", "tun2socks.exe")
		if _, statErr := os.Stat(tunExe); statErr == nil {
			sb.WriteString("tun2socks binary: found\n")
		} else {
			sb.WriteString("tun2socks binary: NOT FOUND\n")
		}
		result := sb.String()
		u.ui(func() {
			progress.Hide()
			dialog.ShowInformation("Диагностика", result, u.window)
		})
	}()
}

// ── AutoStart ────────────────────────────────────────────────────────────────

func (u *mainUI) applyAutoStart(enable bool) {
	if u.current != nil {
		u.current.AutoStart = enable
	}
	if enable {
		u.setAutoStart()
	} else {
		u.removeAutoStart()
	}
}

func (u *mainUI) isAutoStartEnabled() bool {
	exe, _ := os.Executable()
	script := fmt.Sprintf(`(Get-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' -Name 'VanusScrutator' -ErrorAction SilentlyContinue).VanusScrutator -eq '%s'`, exe)
	out, err := exec.Command("powershell", "-NoProfile", "-Command", script).Output()
	if err != nil { return false }
	return strings.TrimSpace(string(out)) == "True"
}

func (u *mainUI) setAutoStart() {
	exe, err := os.Executable()
	if err != nil { return }
	script := fmt.Sprintf(
		`Set-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' -Name 'VanusScrutator' -Value '"%s"'`,
		exe,
	)
	out, err := exec.Command("powershell", "-NoProfile", "-Command", script).CombinedOutput()
	if err != nil {
		u.ui(func() {
			dialog.ShowError(fmt.Errorf("автозапуск: %w\n%s", err, string(out)), u.window)
		})
	}
}

func (u *mainUI) removeAutoStart() {
	script := `Remove-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' -Name 'VanusScrutator' -ErrorAction SilentlyContinue`
	exec.Command("powershell", "-NoProfile", "-Command", script).Run()
}

// ── Log ───────────────────────────────────────────────────────────────────────

func (u *mainUI) addLog(line string) {
	// Только добавляем в буфер — без u.ui() на каждую строку.
	// flushLog() раз в 200мс передаст всё в UI за один раз.
	u.logMu.Lock()
	ts := time.Now().Format("15:04:05")
	u.logBuf = append(u.logBuf, "["+ts+"] "+line)
	u.logMu.Unlock()
}

// flushLog переносит накопленный буфер в UI — вызывается раз в 200мс.
func (u *mainUI) flushLog() {
	u.logMu.Lock()
	lines := u.logBuf
	u.logBuf = nil
	u.logMu.Unlock()

	if len(lines) == 0 {
		return
	}

	u.ui(func() {
		if u.logText == nil {
			return
		}
		u.logLines = append(u.logLines, lines...)
		const maxLines = 500
		if len(u.logLines) > maxLines {
			u.logLines = u.logLines[len(u.logLines)-maxLines:]
		}
		u.logText.SetText(strings.Join(u.logLines, "\n"))
		if u.logScroll != nil {
			u.logScroll.ScrollToBottom()
		}
	})
}

// ── Tunnel Info ───────────────────────────────────────────────────────────────

func (u *mainUI) refreshTunnelInfo(p *profile.Profile) {
	if p == nil { return }
	if u.tunnelInfoPort == nil { return } // вкладка ещё не построена

	port := p.AWGListenPort
	if port == "" { port = "—" }
	u.tunnelInfoPort.SetText(port)

	clientIP := p.AWGClientIP
	if clientIP == "" { clientIP = "—" }
	u.tunnelInfoClientIP.SetText(clientIP)

	serverIP := p.AWGServerIP
	if serverIP == "" { serverIP = "—" }
	u.tunnelInfoServerIP.SetText(serverIP)

	mtu := "—"
	if p.MTU > 0 { mtu = strconv.Itoa(p.MTU) }
	u.tunnelInfoMTU.SetText(mtu)

	jc := p.AWGJc; if jc == 0 { jc = 4 }
	jmin := p.AWGJmin; if jmin == 0 { jmin = 50 }
	jmax := p.AWGJmax; if jmax == 0 { jmax = 1000 }
	s1 := p.AWGS1; if s1 == 0 { s1 = 15 }
	s2 := p.AWGS2; if s2 == 0 { s2 = 24 }
	u.tunnelInfoJunk.SetText(fmt.Sprintf("Jc=%d  Jmin=%d  Jmax=%d  S1=%d  S2=%d", jc, jmin, jmax, s1, s2))

	domain := p.ActiveDomain
	if domain == "" { domain = "—" }
	u.tunnelInfoDomain.SetText(domain)

	xdir := p.XrayClientDir
	if xdir == "" { xdir = "—" }
	u.tunnelInfoXrayDir.SetText(xdir)
}

func sshTest(host, port, user, pass string) (string, error) {
	c, err := sshpkg.Dial(host, port, user, pass)
	if err != nil {
		return "", err
	}
	defer c.Close()
	out, err := c.Run("hostname && echo OK")
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(out), nil
}

func shortStr(s string, n int) string {
	if len(s) <= n { return s }
	return s[:n]
}

// ── HotSwap ───────────────────────────────────────────────────────────────────

func (u *mainUI) startHotSwap() {
	u.stopHotSwap() // на случай повторного вызова
	if u.current == nil || !u.current.HotSwapEnabled || len(u.current.Domains) < 2 {
		return
	}
	interval := u.current.HotSwapInterval
	if interval <= 0 {
		interval = 30
	}
	stop := make(chan struct{})
	u.hotSwapStop = stop
	domains := make([]string, len(u.current.Domains))
	copy(domains, u.current.Domains)
	idx := 0
	// найдём текущий домен в списке
	for i, d := range domains {
		if d == u.current.ActiveDomain {
			idx = i
			break
		}
	}
	go func() {
		ticker := time.NewTicker(time.Duration(interval) * time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				idx = (idx + 1) % len(domains)
				next := domains[idx]
				logger.Logf("[HotSwap] смена домена → %s", next)
				u.ui(func() {
					if u.current == nil { return }
					u.current.ActiveDomain = next
					_ = u.store.Save(u.current)
				})
				p := u.current.Clone()
				if p == nil { continue }
				p.ActiveDomain = next
				newCfg, err := deploy.QuickUpdate(p, deploy.QuickOpDomain, func(msg string) {
					logger.Logf("[HotSwap] %s", msg)
				})
				if err != nil {
					logger.Errorf("[HotSwap] ошибка сервера: %v", err)
					continue
				}
				// Перезапускаем xray клиент с новым конфигом (новый serverName)
				if newCfg != "" {
					if err := u.mgr.RestartXrayClient(newCfg); err != nil {
						logger.Errorf("[HotSwap] перезапуск xray: %v", err)
					} else {
						logger.Logf("[HotSwap] xray клиент перезапущен → %s", next)
						if err := routing.SetTunDNS(p.AWGServerIP); err != nil {
							logger.Errorf("[HotSwap] SetTunDNS: %v", err)
						}
					}
				}
			}
		}
	}()
}

func (u *mainUI) stopHotSwap() {
	if u.hotSwapStop != nil {
		close(u.hotSwapStop)
		u.hotSwapStop = nil
	}
}

