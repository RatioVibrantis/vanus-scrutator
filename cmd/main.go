// cmd/main.go
// Точка входа Vanus Scrutator.
// Компиляция:
//   go build -o vanus-scrutator.exe ./cmd
// Для Windows без консольного окна:
//   go build -ldflags="-H windowsgui" -o vanus-scrutator.exe ./cmd
// Для иконки окна (один раз):
//   fyne package -os windows -icon Icon.png
//   или: go install fyne.io/fyne/v2/cmd/fyne@latest && fyne bundle -o bundled.go Icon.png

//go:generate fyne bundle -o bundled.go Icon.png

package main

import (
	"github.com/yourorg/vanus-scrutator/internal/logger"
	"github.com/yourorg/vanus-scrutator/internal/ui"
)

func main() {
	logger.Init()
	logger.Log("Vanus Scrutator starting...")
	ui.Run()
}
