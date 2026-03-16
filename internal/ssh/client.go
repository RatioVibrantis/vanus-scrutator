// internal/ssh/client.go
// SSH-клиент с поддержкой Password и KeyboardInteractive авторизации.
// Весь вывод команд стримится построчно через канал LogLine.
package ssh

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/yourorg/vanus-scrutator/internal/logger"
)

// ServerConfig — параметры подключения к одному серверу.
type ServerConfig struct {
	Host     string
	Port     string
	User     string
	Password string
	// Timeout подключения. 0 → 30s по умолчанию.
	Timeout time.Duration
}

// Client — обёртка над ssh.Client с логированием через канал.
type Client struct {
	cfg    ServerConfig
	conn   *ssh.Client
	LogLine chan string // читай этот канал для стриминга вывода в UI
}

// NewClient создаёт Client. Не подключается — только сохраняет конфиг.
func NewClient(cfg ServerConfig) *Client {
	return &Client{
		cfg:    cfg,
		LogLine: make(chan string, 256),
	}
}

// Connect устанавливает SSH-соединение.
// Пробует оба метода: password и keyboard-interactive (OpenSSH 8+, Ubuntu 24.04).
func (c *Client) Connect() error {
	timeout := c.cfg.Timeout
	if timeout == 0 {
		timeout = 30 * time.Second
	}
	if c.cfg.Port == "" {
		c.cfg.Port = "22"
	}

	addr := net.JoinHostPort(c.cfg.Host, c.cfg.Port)
	pass := c.cfg.Password

	logger.Logf("[SSH] Connecting to %s@%s (timeout=%s)", c.cfg.User, addr, timeout)

	kbInteractive := ssh.KeyboardInteractive(func(
		user, instruction string, questions []string, echos []bool,
	) ([]string, error) {
		logger.Debugf("[SSH] KeyboardInteractive challenge: user=%s instruction=%q questions=%d", user, instruction, len(questions))
		answers := make([]string, len(questions))
		for i := range questions {
			answers[i] = pass
		}
		return answers, nil
	})

	sshCfg := &ssh.ClientConfig{
		User: c.cfg.User,
		Auth: []ssh.AuthMethod{
			ssh.Password(pass),
			kbInteractive,
		},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), //nolint:gosec
		Timeout:         timeout,
	}

	var err error
	c.conn, err = ssh.Dial("tcp", addr, sshCfg)
	if err != nil {
		logger.Errorf("[SSH] Dial failed: %v", err)
		return fmt.Errorf("ssh dial %s: %w", addr, err)
	}
	msg := fmt.Sprintf("[SSH] Connected → %s@%s", c.cfg.User, addr)
	logger.Log(msg)
	c.log(msg)

	// Keepalive — шлём пустой запрос каждые 30 сек чтобы NAT/firewall не рвали соединение
	// Особенно важно при долгих операциях (DKMS компиляция модуля AWG ~2-5 мин)
	go func() {
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for range ticker.C {
			if c.conn == nil {
				return
			}
			_, _, err := c.conn.SendRequest("keepalive@openssh.com", true, nil)
			if err != nil {
				logger.Debugf("[SSH] keepalive failed: %v", err)
				return
			}
		}
	}()

	return nil
}

// Close закрывает соединение и сигнализирует дренажным горутинам через LogLine.
func (c *Client) Close() {
	if c.conn != nil {
		logger.Debug("[SSH] Closing connection")
		_ = c.conn.Close()
		c.conn = nil
	}
	// Закрываем LogLine — все горутины читающие range c.LogLine завершатся.
	// Делаем это здесь (владелец канала = Client), а не в оркестраторе.
	if c.LogLine != nil {
		close(c.LogLine)
		c.LogLine = nil
	}
}

// RunScript передаёт bash-скрипт через stdin сессии.
// stderr и stdout объединены — всё идёт в LogLine и в лог-файл.
func (c *Client) RunScriptLegacy(script string) (int, error) {
	if c.conn == nil {
		return -1, fmt.Errorf("not connected")
	}

	logger.Debugf("[SSH] RunScript: %d bytes", len(script))
	logger.Debugf("[SSH] Script preview:\n%s", scriptPreview(script, 500))

	sess, err := c.conn.NewSession()
	if err != nil {
		logger.Errorf("[SSH] NewSession failed: %v", err)
		return -1, fmt.Errorf("new session: %w", err)
	}
	defer sess.Close()

	pr, pw := io.Pipe()
	sess.Stdout = pw
	sess.Stderr = pw

	stdinPipe, err := sess.StdinPipe()
	if err != nil {
		logger.Errorf("[SSH] StdinPipe failed: %v", err)
		return -1, fmt.Errorf("stdin pipe: %w", err)
	}

	if err := sess.Start("bash -s"); err != nil {
		logger.Errorf("[SSH] Session start failed: %v", err)
		return -1, fmt.Errorf("session start: %w", err)
	}
	logger.Debug("[SSH] bash -s started, writing script...")

	if _, err := io.WriteString(stdinPipe, script); err != nil {
		logger.Errorf("[SSH] Write script failed: %v", err)
		return -1, fmt.Errorf("write script: %w", err)
	}
	stdinPipe.Close()
	logger.Debug("[SSH] Script written to stdin, waiting for output...")

	scanDone := make(chan struct{})
	go func() {
		defer close(scanDone)
		scanner := bufio.NewScanner(pr)
		for scanner.Scan() {
			line := scanner.Text()
			logger.Log("[REMOTE] " + line)
			c.log(line)
		}
		if err := scanner.Err(); err != nil {
			logger.Errorf("[SSH] Scanner error: %v", err)
		}
	}()

	waitErr := sess.Wait()
	pw.Close()
	<-scanDone

	if waitErr != nil {
		if exitErr, ok := waitErr.(*ssh.ExitError); ok {
			code := exitErr.ExitStatus()
			msg := fmt.Sprintf("[SSH] Script exited with status %d", code)
			logger.Log(msg)
			c.log(msg)
			return code, fmt.Errorf("script exit status %d", code)
		}
		logger.Errorf("[SSH] Session wait error: %v", waitErr)
		return -1, fmt.Errorf("session wait: %w", waitErr)
	}

	logger.Debug("[SSH] Script completed successfully (exit 0)")
	c.log("[SSH] Script completed successfully (exit 0)")
	return 0, nil
}

// RunCommand выполняет одиночную команду.
func (c *Client) RunCommand(cmd string) (string, int, error) {
	if c.conn == nil {
		return "", -1, fmt.Errorf("not connected")
	}

	logger.Debugf("[SSH] RunCommand: %s", cmd)

	sess, err := c.conn.NewSession()
	if err != nil {
		return "", -1, fmt.Errorf("new session: %w", err)
	}
	defer sess.Close()

	var sb strings.Builder
	sess.Stdout = &sb
	sess.Stderr = &sb

	runErr := sess.Run(cmd)
	output := sb.String()
	logger.Debugf("[SSH] RunCommand output: %s", strings.TrimSpace(output))

	if runErr != nil {
		if exitErr, ok := runErr.(*ssh.ExitError); ok {
			logger.Logf("[SSH] RunCommand exit %d", exitErr.ExitStatus())
			return output, exitErr.ExitStatus(), fmt.Errorf("exit %d", exitErr.ExitStatus())
		}
		logger.Errorf("[SSH] RunCommand error: %v", runErr)
		return output, -1, runErr
	}
	return output, 0, nil
}

// TestConnectivity проверяет SSH и возвращает hostname сервера.
func (c *Client) TestConnectivity() (string, error) {
	logger.Log("[SSH] TestConnectivity: hostname && uname -r && id")
	out, _, err := c.RunCommand("hostname && uname -r && id")
	return strings.TrimSpace(out), err
}

func (c *Client) log(msg string) {
	if c.LogLine == nil {
		return
	}
	// recover на случай гонки: канал закрыт между проверкой и отправкой
	defer func() { recover() }() //nolint:errcheck
	select {
	case c.LogLine <- msg:
	default:
		logger.Log("[SSH] LogLine channel full, dropping: " + msg)
	}
}

// scriptPreview возвращает первые n байт скрипта для логирования.
func scriptPreview(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + fmt.Sprintf("\n... [+%d bytes]", len(s)-n)
}

// Dial — удобный конструктор: создаёт Client и сразу подключается.
func Dial(host, port, user, password string) (*Client, error) {
	c := NewClient(ServerConfig{Host: host, Port: port, User: user, Password: password})
	if err := c.Connect(); err != nil {
		return nil, err
	}
	return c, nil
}

// Run выполняет одну команду и возвращает вывод строкой.
func (c *Client) Run(cmd string) (string, error) {
	out, _, err := c.RunCommand(cmd)
	return out, err
}

// RunScript выполняет bash скрипт через stdin, стримит вывод в logFn построчно.
func (c *Client) RunScript(script string, logFn func(string)) (string, error) {
	session, err := c.conn.NewSession()
	if err != nil {
		return "", fmt.Errorf("new session: %w", err)
	}
	defer session.Close()

	// Stdout и Stderr пишем в два отдельных pipe-читателя
	stdoutPR, stdoutPW := io.Pipe()
	stderrPR, stderrPW := io.Pipe()
	session.Stdout = stdoutPW
	session.Stderr = stderrPW

	stdin, err := session.StdinPipe()
	if err != nil {
		return "", fmt.Errorf("stdin pipe: %w", err)
	}

	if err := session.Start("bash -s"); err != nil {
		return "", fmt.Errorf("start bash: %w", err)
	}

	// Пишем скрипт в stdin и закрываем — bash получит EOF и начнёт выполнение
	go func() {
		io.WriteString(stdin, script)
		stdin.Close()
	}()

	// Читаем stdout и stderr параллельно, пишем в общий буфер + logFn
	var mu sync.Mutex
	var sb strings.Builder

	readLines := func(r io.Reader, prefix string) {
		scanner := bufio.NewScanner(r)
		for scanner.Scan() {
			line := scanner.Text()
			mu.Lock()
			sb.WriteString(line + "\n")
			mu.Unlock()
			logger.Logf("[SSH] %s", line)
			if logFn != nil {
				logFn(line)
			}
		}
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); readLines(stdoutPR, "stdout") }()
	go func() { defer wg.Done(); readLines(stderrPR, "stderr") }()

	// Ждём завершения сессии, потом закрываем pipe-writers → readers получат EOF
	waitErr := session.Wait()
	stdoutPW.Close()
	stderrPW.Close()
	wg.Wait() // ждём что оба scanner-а дочитали

	return sb.String(), waitErr
}
