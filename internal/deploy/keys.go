// internal/deploy/keys.go
// KeygenResultRef — псевдоним для передачи ключей из orchestrator в UI
// через Progress-канал без циклического импорта payload->ui->deploy.
package deploy

// KeygenResultRef дублирует payload.KeygenResult для передачи через Progress.
type KeygenResultRef struct {
	XrayPrivKey      string
	XrayPubKey       string
	XrayUUID         string
	XrayShortID      string
	AWGServerPrivKey string
	AWGServerPubKey  string
	AWGClientPrivKey string
	AWGClientPubKey  string
}
