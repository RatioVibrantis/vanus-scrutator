// internal/tray/tray.go
//
// Системный трей Windows через fyne.io/systray.
// Запускать в отдельной горутине ДО w.ShowAndRun().
//
// Схема:
//   tray.Run(showFn, connectFn, disconnectFn, quitFn) — блокирует
//   tray.SetConnected(true/false)                      — меняет иконку и состояние пунктов меню
package tray

import (
	"sync"

	"fyne.io/systray"
)

var (
	showFn       func()
	connectFn    func()
	disconnectFn func()
	quitFn       func()

	mu          sync.Mutex
	mConnect    *systray.MenuItem
	mDisconnect *systray.MenuItem
)

// Run запускает трей. Блокирует до вызова systray.Quit().
//
//	showFn       — открыть главное окно
//	connectFn    — запустить подключение
//	disconnectFn — отключиться
//	quitFn       — остановить туннель + выйти
func Run(show, connect, disconnect, quit func()) {
	showFn = show
	connectFn = connect
	disconnectFn = disconnect
	quitFn = quit
	systray.Run(onReady, onExit)
}

// Quit завершает трей (вызывать при app.Quit).
func Quit() {
	systray.Quit()
}

// SetConnected меняет иконку трея и состояние пунктов Connect/Disconnect.
// Безопасно вызывать из любой горутины.
func SetConnected(c bool) {
	mu.Lock()
	defer mu.Unlock()
	if c {
		systray.SetIcon(iconConnected)
		systray.SetTooltip("Vanus Scrutator — Подключён")
		if mConnect != nil {
			mConnect.Disable()
		}
		if mDisconnect != nil {
			mDisconnect.Enable()
		}
	} else {
		systray.SetIcon(iconDisconnected)
		systray.SetTooltip("Vanus Scrutator — Отключён")
		if mConnect != nil {
			mConnect.Enable()
		}
		if mDisconnect != nil {
			mDisconnect.Disable()
		}
	}
}

// IconBytes возвращает байты основной иконки приложения (для fyne app).
func IconBytes() []byte { return iconBytes }

// ─────────────────────────────────────────────

func onReady() {
	// Стартуем с серой иконкой (отключено)
	systray.SetIcon(iconDisconnected)
	systray.SetTitle("Vanus Scrutator")
	systray.SetTooltip("Vanus Scrutator — Отключён")

	mShow := systray.AddMenuItem("Открыть", "Показать главное окно")
	systray.AddSeparator()

	mu.Lock()
	mConnect = systray.AddMenuItem("Подключить", "Запустить VPN туннель")
	mDisconnect = systray.AddMenuItem("Отключить", "Остановить VPN туннель")
	mDisconnect.Disable() // при старте отключаем Disconnect
	mu.Unlock()

	systray.AddSeparator()
	mQuit := systray.AddMenuItem("Выход", "Остановить туннель и выйти")

	go func() {
		for {
			select {
			case <-mShow.ClickedCh:
				if showFn != nil {
					showFn()
				}
			case <-mConnect.ClickedCh:
				if connectFn != nil {
					connectFn()
				}
			case <-mDisconnect.ClickedCh:
				if disconnectFn != nil {
					disconnectFn()
				}
			case <-mQuit.ClickedCh:
				if quitFn != nil {
					quitFn()
				}
				systray.Quit()
				return
			}
		}
	}()
}

func onExit() {}
