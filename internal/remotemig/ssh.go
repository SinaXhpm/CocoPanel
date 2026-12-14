// Package remotemig moves accounts from a live cPanel or DirectAdmin server
// to AdiosPanel, or imports backup files already on this server.
//
// The old server keeps serving and is never modified: commands are read-only
// except one private temporary folder this package creates and removes.
// Heavy commands run at the lowest CPU and IO priority, disk space on the
// old server is checked before any backup is written there, and home folders
// are streamed instead of copied to its disk. Nothing changes on AdiosPanel
// unless the run is started with Execute.
package remotemig

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

// SSHConfig describes how to reach the old server.
type SSHConfig struct {
	Host     string
	Port     int
	User     string // usually root
	KeyFile  string // private key (OpenSSH format)
	Password string // used when no key is given
	// HostKey pins the server key ("SHA256:..."), or KnownHosts names a
	// known_hosts file. One is required: an unverified server is refused.
	HostKey    string
	KnownHosts string
	Timeout    time.Duration
}

// HostKeyError reports an unknown or unexpected server key with its
// fingerprint, so the operator can compare it with the old server's own.
type HostKeyError struct {
	Host        string
	Fingerprint string
	Mismatch    bool
}

func (e *HostKeyError) Error() string {
	if e.Mismatch {
		return fmt.Sprintf("host key of %s is %s, which does not match the expected key; refusing to connect", e.Host, e.Fingerprint)
	}
	return fmt.Sprintf("host key of %s is %s; check it on the old server (ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub) and pass it as --host-key", e.Host, e.Fingerprint)
}

// SSH runs commands on the old server.
type SSH struct {
	client *ssh.Client
	host   string
}

var hostRe = regexp.MustCompile(`^[A-Za-z0-9.:\[\]-]{1,253}$`)

// Dial connects and verifies the server's host key.
func Dial(ctx context.Context, cfg SSHConfig) (*SSH, error) {
	if !hostRe.MatchString(cfg.Host) {
		return nil, errors.New("invalid host name")
	}
	if cfg.Port == 0 {
		cfg.Port = 22
	}
	if cfg.User == "" {
		cfg.User = "root"
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = 20 * time.Second
	}
	var auth []ssh.AuthMethod
	if cfg.KeyFile != "" {
		raw, err := os.ReadFile(cfg.KeyFile)
		if err != nil {
			return nil, fmt.Errorf("private key: %w", err)
		}
		signer, err := ssh.ParsePrivateKey(raw)
		if err != nil {
			return nil, fmt.Errorf("private key: %w", err)
		}
		auth = append(auth, ssh.PublicKeys(signer))
	}
	if cfg.Password != "" {
		auth = append(auth, ssh.Password(cfg.Password))
	}
	if len(auth) == 0 {
		return nil, errors.New("give a private key or a password for the old server")
	}
	addr := net.JoinHostPort(strings.Trim(cfg.Host, "[]"), strconv.Itoa(cfg.Port))
	var check ssh.HostKeyCallback
	switch {
	case cfg.HostKey != "":
		want := strings.TrimSpace(cfg.HostKey)
		check = func(_ string, _ net.Addr, key ssh.PublicKey) error {
			got := ssh.FingerprintSHA256(key)
			if got != want {
				return &HostKeyError{Host: cfg.Host, Fingerprint: got, Mismatch: true}
			}
			return nil
		}
	case cfg.KnownHosts != "":
		kh, err := knownhosts.New(cfg.KnownHosts)
		if err != nil {
			return nil, fmt.Errorf("known_hosts: %w", err)
		}
		check = func(h string, a net.Addr, key ssh.PublicKey) error {
			if err := kh(h, a, key); err != nil {
				var ke *knownhosts.KeyError
				return &HostKeyError{Host: cfg.Host, Fingerprint: ssh.FingerprintSHA256(key), Mismatch: errors.As(err, &ke) && len(ke.Want) > 0}
			}
			return nil
		}
	default:
		check = func(_ string, _ net.Addr, key ssh.PublicKey) error {
			return &HostKeyError{Host: cfg.Host, Fingerprint: ssh.FingerprintSHA256(key)}
		}
	}
	d := net.Dialer{Timeout: cfg.Timeout}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	sc, chans, reqs, err := ssh.NewClientConn(conn, addr, &ssh.ClientConfig{
		User: cfg.User, Auth: auth, HostKeyCallback: check, Timeout: cfg.Timeout,
	})
	if err != nil {
		conn.Close()
		var hk *HostKeyError
		if errors.As(err, &hk) {
			return nil, hk
		}
		return nil, err
	}
	return &SSH{client: ssh.NewClient(sc, chans, reqs), host: cfg.Host}, nil
}

func (s *SSH) Close() error { return s.client.Close() }

// Output runs cmd and returns at most max bytes of its standard output.
func (s *SSH) Output(ctx context.Context, cmd string, max int64) ([]byte, error) {
	sess, err := s.client.NewSession()
	if err != nil {
		return nil, err
	}
	defer sess.Close()
	stop := context.AfterFunc(ctx, func() { _ = sess.Close() })
	defer stop()
	var stderr limitedBuffer
	stderr.max = 4096
	sess.Stderr = &stderr
	out, err := sess.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := sess.Start(cmd); err != nil {
		return nil, err
	}
	data, rerr := io.ReadAll(io.LimitReader(out, max+1))
	_, _ = io.Copy(io.Discard, out)
	werr := sess.Wait()
	if rerr != nil {
		return nil, rerr
	}
	if int64(len(data)) > max {
		return nil, errors.New("remote command printed more than expected")
	}
	if werr != nil {
		return data, remoteErr(cmd, werr, stderr.String())
	}
	return data, nil
}

// Stream runs cmd and hands its standard output to read. The command's exit
// status is checked after read returns.
func (s *SSH) Stream(ctx context.Context, cmd string, read func(io.Reader) error) error {
	sess, err := s.client.NewSession()
	if err != nil {
		return err
	}
	defer sess.Close()
	stop := context.AfterFunc(ctx, func() { _ = sess.Close() })
	defer stop()
	var stderr limitedBuffer
	stderr.max = 4096
	sess.Stderr = &stderr
	out, err := sess.StdoutPipe()
	if err != nil {
		return err
	}
	if err := sess.Start(cmd); err != nil {
		return err
	}
	rerr := read(out)
	_, _ = io.Copy(io.Discard, out)
	werr := sess.Wait()
	if rerr != nil {
		return rerr
	}
	if werr != nil {
		return remoteErr(cmd, werr, stderr.String())
	}
	return nil
}

func remoteErr(cmd string, err error, stderr string) error {
	first, _, _ := strings.Cut(cmd, " ")
	msg := strings.TrimSpace(stderr)
	if i := strings.IndexByte(msg, '\n'); i > 0 {
		msg = msg[:i]
	}
	return fmt.Errorf("%s on the old server failed: %v %s", first, err, msg)
}

type limitedBuffer struct {
	bytes.Buffer
	max int
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if room := b.max - b.Len(); room > 0 {
		if len(p) > room {
			b.Buffer.Write(p[:room])
		} else {
			b.Buffer.Write(p)
		}
	}
	return len(p), nil
}

// quote makes s one shell word. Callers validate values first; quoting is
// a second line of defense.
func quote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// gentle runs a command at the lowest CPU and IO priority, so a live server
// keeps serving visitors first.
func gentle(cmd string) string {
	return "nice -n 19 ionice -c3 " + cmd
}
