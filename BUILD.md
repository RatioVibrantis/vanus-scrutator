# Сборка Vanus Scrutator

## Обычная сборка (без иконки окна)
```
go build -ldflags="-H windowsgui" -o vanus-scrutator.exe ./cmd
```

## Сборка с иконкой окна/taskbar (рекомендуется)
```
# 1. Установить fyne CLI (один раз)
go install fyne.io/fyne/v2/cmd/fyne@latest

# 2. Собрать с иконкой
cd cmd
fyne package -os windows -icon Icon.png -name "Vanus Scrutator" -appID com.yourorg.vanus-scrutator
```

`fyne package` создаст `vanus-scrutator.exe` с иконкой встроенной в .exe через .syso.
