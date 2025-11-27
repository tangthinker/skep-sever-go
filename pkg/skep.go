package pkg

import (
	"fmt"
	"strings"
	"time"

	encrypt "github.com/tangthinker/encrypt-conn-tools/pkg"
)

const DefaultTimeout = 3 * time.Second

type Skep struct {
	conn Conn

	signKey string // ECDSA私钥

	timeout time.Duration

	salts []string
}

func NewSkep(conn Conn, timeout time.Duration, salts []string, signKey string) *Skep {
	if timeout == time.Duration(0) {
		timeout = DefaultTimeout
	}
	return &Skep{
		conn:    conn,
		signKey: signKey,
		timeout: timeout,
		salts:   salts,
	}
}

// Handshake 握手
// 返回协商后的密钥
func (s *Skep) Handshake() (string, error) {
	msg, err := s.readTimeout()
	if err != nil {
		return "", fmt.Errorf("read message: %w", err)
	}

	// client:start:<client_pub>:<client_nonce>
	parts := strings.Split(msg, ":")
	if len(parts) != 4 || parts[0] != "client" || parts[1] != "start" {
		return "", fmt.Errorf("invalid client start message: %s", msg)
	}

	clientPub := parts[2]
	clientNonce := parts[3]

	serverPub, serverPriv := encrypt.GenerateKeyPairECDH()

	// sign = sign_func(server_pub, client_pub, client_nonce)
	signData := fmt.Sprintf("%s:%s:%s", serverPub, clientPub, clientNonce)
	sign := encrypt.SignECDSA(signData, s.signKey)

	// server:start:<server_pub>:<sign>
	serverMsg := fmt.Sprintf("server:start:%s:%s", serverPub, sign)
	if err := s.writeTimeout(serverMsg); err != nil {
		return "", fmt.Errorf("write server start message: %w", err)
	}

	// client:ok

	clientMsg, err := s.readTimeout()
	if err != nil {
		return "", fmt.Errorf("read client message: %w", err)
	}

	if clientMsg != "client:ok" {
		return "", fmt.Errorf("invalid client response: %s", clientMsg)
	}

	// server:ok
	serverMsg = "server:ok"
	if err := s.writeTimeout(serverMsg); err != nil {
		return "", fmt.Errorf("write server ok message: %w", err)
	}

	sharedKey, err := encrypt.GenerateSharedKey(serverPriv, clientPub)
	if err != nil {
		return "", fmt.Errorf("generate shared key: %w", err)
	}

	factors := append([]string{sharedKey}, s.salts...)

	return encrypt.DeriveKey(factors...), nil
}

func (s *Skep) readTimeout() (string, error) {
	timeout := time.NewTimer(s.timeout)
	defer timeout.Stop()

	type result struct {
		msg string
		err error
	}
	resultChan := make(chan result, 1)

	go func() {
		msg, err := s.conn.ReadFunc()
		resultChan <- result{msg, err}
		close(resultChan)
	}()

	select {
	case <-timeout.C:
		s.conn.Close()
		return "", fmt.Errorf("read timeout")
	case res := <-resultChan:
		if res.err != nil {
			return "", fmt.Errorf("read message: %w", res.err)
		}
		return res.msg, nil
	}
}

func (s *Skep) writeTimeout(msg string) error {
	timeout := time.NewTimer(s.timeout)
	defer timeout.Stop()

	type result struct {
		err error
	}
	resultChan := make(chan result, 1)

	go func() {
		err := s.conn.WriteFunc(msg)
		resultChan <- result{err}
		close(resultChan)
	}()

	select {
	case <-timeout.C:
		s.conn.Close()
		return fmt.Errorf("write timeout")
	case res := <-resultChan:
		if res.err != nil {
			return fmt.Errorf("write message: %w", res.err)
		}
		return nil
	}
}
