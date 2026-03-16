// internal/logger/logger.go
//
// Глобальный логгер — пишет одновременно:
//   1. В файл vanus_debug.log рядом с .exe (всегда, с ротацией по размеру)
//   2. Через callback в UI (addLog) — только INFO и ERROR уровни
//
// Использование:
//   logger.Init()           // вызвать один раз при старте
//   logger.Log("msg")       // INFO → файл + UI
//   logger.Logf("fmt", v)   // INFO → файл + UI
//   logger.Debug("msg")     // DEBUG → только файл
//   logger.Debugf("fmt", v) // DEBUG → только файл
//   logger.SetUICallback(f) // подключить UI
package logger

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

const (
	maxLogSize  = 10 * 1024 * 1024 // 10 MB — после этого ротация
	logFileName = "vanus_debug.log"
)

var (
	mu         sync.Mutex
	logFile    *os.File
	logPath    string
	uiCallback func(string)
)

// Init открывает лог-файл. Вызывать один раз при старте приложения.
func Init() {
	mu.Lock()
	defer mu.Unlock()

	dir := exeDir()
	logPath = filepath.Join(dir, logFileName)

	f, err := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		logPath = filepath.Join(".", logFileName)
		f, err = os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
		if err != nil {
			return
		}
	}
	logFile = f

	header := fmt.Sprintf(
		"\n\n========== VANUS SCRUTATOR SESSION START ==========\n"+
			"Time:    %s\n"+
			"OS:      %s/%s\n"+
			"LogFile: %s\n"+
			"====================================================\n",
		time.Now().Format("2006-01-02 15:04:05"),
		runtime.GOOS, runtime.GOARCH,
		logPath,
	)
	_, _ = f.WriteString(header)
}

// SetUICallback подключает функцию которая будет вызываться для INFO/ERROR строк.
func SetUICallback(cb func(string)) {
	mu.Lock()
	defer mu.Unlock()
	uiCallback = cb
}

// LogPath возвращает путь к лог-файлу.
func LogPath() string {
	mu.Lock()
	defer mu.Unlock()
	return logPath
}

// Log записывает INFO строку в файл и UI.
func Log(msg string) {
	write("INFO", msg, true)
}

// Logf записывает форматированную INFO строку в файл и UI.
func Logf(format string, args ...interface{}) {
	write("INFO", fmt.Sprintf(format, args...), true)
}

// Debug записывает строку только в файл (не в UI).
func Debug(msg string) {
	write("DEBUG", msg, false)
}

// Debugf записывает форматированную строку только в файл (не в UI).
func Debugf(format string, args ...interface{}) {
	write("DEBUG", fmt.Sprintf(format, args...), false)
}

// Error записывает ошибку в файл и UI.
func Error(msg string, err error) {
	if err != nil {
		write("ERROR", fmt.Sprintf("%s: %v", msg, err), true)
	} else {
		write("ERROR", msg, true)
	}
}

// Errorf записывает ошибку в файл и UI.
func Errorf(format string, args ...interface{}) {
	write("ERROR", fmt.Sprintf(format, args...), true)
}

// Section записывает разделитель только в файл.
func Section(name string) {
	line := strings.Repeat("─", 50)
	write("────", fmt.Sprintf("%s %s %s", line, name, line), false)
}

// write — внутренняя запись.
func write(level, msg string, toUI bool) {
	ts := time.Now().Format("2006-01-02 15:04:05.000")
	line := fmt.Sprintf("[%s] [%s] %s", ts, level, msg)

	mu.Lock()
	defer mu.Unlock()

	// Файл — всегда
	if logFile != nil {
		if info, err := logFile.Stat(); err == nil && info.Size() > maxLogSize {
			rotate()
		}
		_, _ = fmt.Fprintln(logFile, line)
	}

	// UI — только если toUI=true
	if toUI && uiCallback != nil {
		uiCallback(line)
	}
}

func rotate() {
	if logFile == nil {
		return
	}
	_ = logFile.Close()
	backup := strings.TrimSuffix(logPath, ".log") + "_" +
		time.Now().Format("20060102_150405") + ".log"
	_ = os.Rename(logPath, backup)
	f, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY, 0644)
	if err == nil {
		logFile = f
		_, _ = fmt.Fprintln(f, "[ROTATE] Log rotated. Previous: "+backup)
	}
}

func exeDir() string {
	exe, err := os.Executable()
	if err != nil {
		return "."
	}
	resolved, err := filepath.EvalSymlinks(exe)
	if err != nil {
		resolved = exe
	}
	dir := filepath.Dir(resolved)
	test := filepath.Join(dir, ".write_test")
	if f, err := os.Create(test); err == nil {
		f.Close()
		os.Remove(test)
		return dir
	}
	wd, _ := os.Getwd()
	return wd
}

// LogFilePath возвращает путь к лог-файлу (алиас для LogPath).
func LogFilePath() string { return LogPath() }
