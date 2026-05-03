package keys

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"errors"
	"os"
	"strconv"
	"time"

	"github.com/google/uuid"
	_ "github.com/mattn/go-sqlite3"
)

type Key struct {
	PrivateKey *rsa.PrivateKey
	Kid        string
	ExpiresAt  time.Time
}

type Manager struct{}

var db *sql.DB

func InitDB() error {
	var err error

	db, err = sql.Open("sqlite3", "totally_not_my_privateKeys.db")
	if err != nil {
		return err
	}

	createTable := `
	CREATE TABLE IF NOT EXISTS keys (
		kid INTEGER PRIMARY KEY AUTOINCREMENT,
		key TEXT NOT NULL,
		exp INTEGER NOT NULL
	);`

	_, err = db.Exec(createTable)
	if err != nil {
		return err
	}

	createUsersTable := `
CREATE TABLE IF NOT EXISTS users(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    email TEXT UNIQUE,
    date_registered TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    last_login TIMESTAMP
);`

	createAuthLogsTable := `
CREATE TABLE IF NOT EXISTS auth_logs(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    request_ip TEXT NOT NULL,
    request_timestamp INTEGER,
    user_id INTEGER
);`

	_, err = db.Exec(createAuthLogsTable)
	if err != nil {
		return err
	}

	_, err = db.Exec(createUsersTable)
	if err != nil {
		return err
	}
	return nil
}

func getAESKey() ([]byte, error) {
	secret := os.Getenv("NOT_MY_KEY")
	if secret == "" {
		return nil, errors.New("NOT_MY_KEY environment variable is not set")
	}

	hash := sha256.Sum256([]byte(secret))
	return hash[:], nil
}

func encryptPrivateKey(data []byte) (string, error) {
	key, err := getAESKey()
	if err != nil {
		return "", err
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}

	nonce := make([]byte, gcm.NonceSize())
	_, err = rand.Read(nonce)
	if err != nil {
		return "", err
	}

	ciphertext := gcm.Seal(nonce, nonce, data, nil)
	return base64.StdEncoding.EncodeToString(ciphertext), nil
}

func decryptPrivateKey(encryptedText string) ([]byte, error) {
	key, err := getAESKey()
	if err != nil {
		return nil, err
	}

	encryptedData, err := base64.StdEncoding.DecodeString(encryptedText)
	if err != nil {
		return nil, err
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	nonceSize := gcm.NonceSize()
	if len(encryptedData) < nonceSize {
		return nil, errors.New("encrypted data is too short")
	}

	nonce := encryptedData[:nonceSize]
	ciphertext := encryptedData[nonceSize:]

	return gcm.Open(nil, nonce, ciphertext, nil)
}

func NewManager() (*Manager, error) {
	err := InitDB()
	if err != nil {
		return nil, err
	}

	_, err = generateKey(time.Now().Add(1 * time.Hour))
	if err != nil {
		return nil, err
	}

	_, err = generateKey(time.Now().Add(-1 * time.Hour))
	if err != nil {
		return nil, err
	}

	return &Manager{}, nil
}

func generateKey(expiry time.Time) (*Key, error) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}

	kid := uuid.New().String()
	privateKeyBytes := x509.MarshalPKCS1PrivateKey(priv)

	encryptedKey, err := encryptPrivateKey(privateKeyBytes)
	if err != nil {
		return nil, err
	}

	result, err := db.Exec(
		"INSERT INTO keys (key, exp) VALUES (?, ?)",
		encryptedKey,
		expiry.Unix(),
	)
	if err != nil {
		return nil, err
	}

	kidInt, err := result.LastInsertId()
	if err != nil {
		return nil, err
	}

	kid = strconv.FormatInt(kidInt, 10)

	if err != nil {
		return nil, err
	}

	return &Key{
		PrivateKey: priv,
		Kid:        kid,
		ExpiresAt:  expiry,
	}, nil
}

func (m *Manager) GetValidKey() *Key {
	row := db.QueryRow(
		"SELECT kid, key, exp FROM keys WHERE exp > ? LIMIT 1",
		time.Now().Unix(),
	)

	return scanKey(row)
}

func (m *Manager) GetExpiredKey() *Key {
	row := db.QueryRow(
		"SELECT kid, key, exp FROM keys WHERE exp < ? LIMIT 1",
		time.Now().Unix(),
	)

	return scanKey(row)
}

func scanKey(row *sql.Row) *Key {
	var kidInt int64
	var encryptedKey string
	var expiresAtUnix int64

	err := row.Scan(&kidInt, &encryptedKey, &expiresAtUnix)
	if err != nil {
		return nil
	}

	privateKeyBytes, err := decryptPrivateKey(encryptedKey)
	if err != nil {
		return nil
	}

	priv, err := x509.ParsePKCS1PrivateKey(privateKeyBytes)
	if err != nil {
		return nil
	}

	kid := strconv.FormatInt(kidInt, 10)

	return &Key{
		PrivateKey: priv,
		Kid:        kid,
		ExpiresAt:  time.Unix(expiresAtUnix, 0),
	}
}
func DB() *sql.DB {
	return db
}
