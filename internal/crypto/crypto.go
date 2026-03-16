// internal/crypto/crypto.go
//
// Шифрование профилей: PBKDF2 + AES-256-GCM
//
// Формат зашифрованного файла:
//   [4 bytes] magic "VANS"
//   [1 byte]  version = 1
//   [32 bytes] salt (random)
//   [12 bytes] nonce (random)
//   [N bytes]  ciphertext (AES-256-GCM)
package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"

	"golang.org/x/crypto/pbkdf2"
)

const (
	magic      = "VANS"
	version    = byte(1)
	saltSize   = 32
	nonceSize  = 12
	keySize    = 32 // AES-256
	pbkdf2Iter = 100_000
	headerSize = 4 + 1 + saltSize + nonceSize // magic + version + salt + nonce
)

var ErrWrongPassword = errors.New("неверный мастер-пароль")

// Encrypt шифрует plaintext с заданным паролем.
func Encrypt(plaintext []byte, password string) ([]byte, error) {
	salt := make([]byte, saltSize)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return nil, fmt.Errorf("generate salt: %w", err)
	}

	nonce := make([]byte, nonceSize)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("generate nonce: %w", err)
	}

	key := deriveKey(password, salt)

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("new cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("new gcm: %w", err)
	}

	ciphertext := gcm.Seal(nil, nonce, plaintext, nil)

	// Собираем результат: magic + version + salt + nonce + ciphertext
	out := make([]byte, 0, headerSize+len(ciphertext))
	out = append(out, []byte(magic)...)
	out = append(out, version)
	out = append(out, salt...)
	out = append(out, nonce...)
	out = append(out, ciphertext...)
	return out, nil
}

// Decrypt расшифровывает данные зашифрованные через Encrypt.
// Возвращает ErrWrongPassword если пароль неверный.
func Decrypt(data []byte, password string) ([]byte, error) {
	if len(data) < headerSize+16 { // 16 = минимум GCM tag
		return nil, fmt.Errorf("данные слишком короткие")
	}

	// Проверяем magic
	if string(data[:4]) != magic {
		return nil, fmt.Errorf("неверный формат файла (не VANS)")
	}

	off := 4
	ver := data[off]
	off++
	if ver != version {
		return nil, fmt.Errorf("неподдерживаемая версия формата: %d", ver)
	}

	salt := data[off : off+saltSize]
	off += saltSize
	nonce := data[off : off+nonceSize]
	off += nonceSize
	ciphertext := data[off:]

	key := deriveKey(password, salt)

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("new cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("new gcm: %w", err)
	}

	plaintext, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return nil, ErrWrongPassword
	}
	return plaintext, nil
}

// IsEncrypted возвращает true если данные зашифрованы через этот пакет.
func IsEncrypted(data []byte) bool {
	return len(data) >= 4 && string(data[:4]) == magic
}

// VerifyPassword проверяет пароль без полной расшифровки (пробует расшифровать).
func VerifyPassword(data []byte, password string) bool {
	_, err := Decrypt(data, password)
	return err == nil
}

func deriveKey(password string, salt []byte) []byte {
	return pbkdf2.Key([]byte(password), salt, pbkdf2Iter, keySize, sha256.New)
}
