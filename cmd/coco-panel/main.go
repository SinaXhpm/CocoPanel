// coco-panel serves the unprivileged CocoPanel API and embedded UI over TLS or management socket.
package main

import (
	"context"
	"crypto/tls"
	"embed"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/coco-panel/cocopanel/internal/agentclient"
	"github.com/coco-panel/cocopanel/internal/migration"
	"github.com/coco-panel/cocopanel/internal/panelapi"
	"github.com/coco-panel/cocopanel/internal/panelauth"
)

//go:embed web/*
var embeddedWeb embed.FS

func embeddedStaticFS() (http.FileSystem, error) {
	sub, err := fs.Sub(embeddedWeb, "web")
	if err != nil {
		return nil, err
	}
	return http.FS(sub), nil
}

// rootPeer marks a connection whose other end runs as root.
type rootPeer struct{}

func markRootPeer(ctx context.Context, c net.Conn) context.Context {
	if uid, ok := peerUID(c); ok && uid == 0 {
		return context.WithValue(ctx, rootPeer{}, true)
	}
	return ctx
}

func wrapManagementProxy(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		values := r.Header.Values("X-Coco-Client-IP")
		// The management web server always sends the client's address, so a
		// request without one came from a program on this server: from root's
		// commands (whmapi1, /scripts), or it is refused.
		if root, _ := r.Context().Value(rootPeer{}).(bool); root && len(values) == 0 {
			r.RemoteAddr = "127.0.0.1:0"
			next.ServeHTTP(w, r.WithContext(panelapi.WithLocalRoot(r.Context())))
			return
		}
		if len(values) != 1 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		ip, err := netip.ParseAddr(values[0])
		if err != nil || ip.Zone() != "" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		r.RemoteAddr = netip.AddrPortFrom(ip, 0).String()
		r.Header.Del("X-Coco-Client-IP")
		next.ServeHTTP(w, r)
	})
}

func serveManagementSocket(srv *http.Server) error {
	if os.Getenv("LISTEN_PID") != strconv.Itoa(os.Getpid()) || os.Getenv("LISTEN_FDS") != "1" {
		return errors.New("exactly one systemd listener required")
	}
	file := os.NewFile(3, "management-nginx")
	if file == nil {
		return errors.New("missing activation descriptor")
	}
	defer file.Close()
	listener, err := net.FileListener(file)
	if err != nil {
		return err
	}
	defer listener.Close()
	addr, ok := listener.Addr().(*net.UnixAddr)
	if !ok || addr.Net != "unix" {
		return errors.New("activation requires a Unix stream socket")
	}
	info, err := os.Lstat(addr.Name)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSocket == 0 || info.Mode().Perm()&0007 != 0 {
		return errors.New("socket access must be restricted to the management proxy")
	}
	srv.Handler = wrapManagementProxy(srv.Handler)
	srv.ConnContext = markRootPeer
	return srv.Serve(listener)
}

func run(args []string, out io.Writer) error {
	if len(args) == 0 {
		return errors.New("expected bootstrap, backup-db, account-settings, inspect-migration, export-metadata, ingest-mail-report, migrate, or serve")
	}
	cmd := args[0]
	if cmd == "migrate" {
		return runMigrate(args[1:], out, os.Stderr, os.Stdin)
	}
	f := flag.NewFlagSet(cmd, flag.ContinueOnError)
	stateDir := f.String("state", "/var/lib/coco-panel", "private panel state directory")

	var username, role, owner, allowCIDR, dest string
	var listen, cert, key, agentSocket, identityDir, guardSocket, publicIPs, acmeWebroot, incomingDir string
	var socketMode, again bool
	var account, recipient string
	var product, archivePath string

	switch cmd {
	case "inspect-migration":
		f.StringVar(&archivePath, "archive", "", "source account tar, tar.gz, or tar.zst archive")
	case "export-metadata":
		f.StringVar(&account, "account", "", "managed account to export")
		f.StringVar(&product, "format", "", "target archive format: cpanel or directadmin")
	case "ingest-mail-report":
		f.StringVar(&account, "account", "", "account from the Postfix transport map")
		f.StringVar(&recipient, "recipient", "", "SMTP envelope recipient")
	case "bootstrap":
		f.StringVar(&username, "username", "", "initial user login name")
		f.StringVar(&role, "role", panelauth.RoleAdmin, "role: admin, reseller, or user")
		f.StringVar(&owner, "owner", "root", "reseller owner scope")
		f.StringVar(&allowCIDR, "allow-cidr", "", "optional login CIDR restriction")
		f.BoolVar(&again, "again", false, "for a second run of the installer: a login of this name that has never signed in gets this password")
	case "backup-db":
		f.StringVar(&dest, "dest", "", "destination SQLite backup path")
	case "account-settings":
		f.StringVar(&account, "account", "", "account whose panel-only settings (mail filters, Git repositories, Web Disk logins, file manager preferences) the agent puts into a backup")
	case "serve":
		f.StringVar(&listen, "listen", "", "TLS listener address (for example 127.0.0.1:2087)")
		f.StringVar(&cert, "cert", "", "PEM certificate chain")
		f.StringVar(&key, "key", "", "PEM private key")
		f.BoolVar(&socketMode, "systemd-socket", false, "serve via systemd management Unix socket")
		f.StringVar(&agentSocket, "agent-socket", "/run/coco-agent.sock", "root agent Unix socket path")
		f.StringVar(&identityDir, "identity-dir", "/var/lib/coco-account-id", "coco-account-id state directory")
		f.StringVar(&guardSocket, "guard-socket", "/run/coco-guard/control.sock", "coco-guard control socket (empty to turn off)")
		f.StringVar(&publicIPs, "public-ip", "", "this server's public IP addresses, comma-separated (needed behind NAT)")
		f.StringVar(&acmeWebroot, "acme-webroot", "", "web root the front web server serves ACME challenges from (empty turns automatic certificates off)")
		f.StringVar(&incomingDir, "incoming", "", "the agent's incoming backup folder, for uploads (empty turns uploads off)")
	default:
		return errors.New("unknown subcommand")
	}

	if err := f.Parse(args[1:]); err != nil {
		return err
	}
	if f.NArg() != 0 {
		return errors.New("unexpected positional arguments")
	}

	if cmd == "inspect-migration" {
		if archivePath == "" {
			return errors.New("provide -archive PATH")
		}
		file, err := os.Open(archivePath)
		if err != nil {
			return err
		}
		defer file.Close()
		raw, err := io.ReadAll(io.LimitReader(file, migration.MaxArchiveUploadBytes+1))
		if err != nil {
			return err
		}
		inputs, err := migration.InspectTarArchive(raw)
		if err != nil {
			return err
		}
		plan, err := migration.BuildDryRunPlan(migration.PlanRequest{Inputs: inputs}, 0, 0, time.Now())
		if err != nil {
			return err
		}
		if err := json.NewEncoder(out).Encode(struct {
			Scope    string                 `json:"scope"`
			Metadata migration.DryRunReport `json:"metadata"`
		}{"metadata_only", plan.Report}); err != nil {
			return err
		}
		if len(plan.Report.Holds) != 0 {
			return errors.New("migration metadata has unresolved holds")
		}
		return nil
	}

	store, err := panelauth.Open(*stateDir)
	if err != nil {
		return err
	}
	defer store.Close()
	ctx := context.Background()

	switch cmd {
	case "export-metadata":
		acct, routes, err := store.AccountExportMetadata(ctx, account)
		if err != nil {
			return err
		}
		var domains []string
		if acct.Domains != "" {
			if err := json.Unmarshal([]byte(acct.Domains), &domains); err != nil {
				return err
			}
		}
		var forwarders []agentclient.MailForwarderSpec
		for _, route := range routes {
			forwarders = append(forwarders, agentclient.MailForwarderSpec{Source: route.Source, Destinations: route.Destinations})
		}
		archive, _, err := migration.ExportArchiveTarGz(product, acct.Account, acct.Owner, acct.Domain, acct.Plan, acct.Suspended, domains, forwarders)
		if err != nil {
			return err
		}
		_, err = out.Write(archive)
		return err
	case "ingest-mail-report":
		return panelapi.DeliverMailReport(ctx, store, account, recipient, os.Stdin)
	case "bootstrap":
		pw := strings.TrimSpace(os.Getenv("COCO_PANEL_PASSWORD"))
		if pw == "" {
			raw, readErr := io.ReadAll(&io.LimitedReader{R: os.Stdin, N: 1024})
			if readErr == nil {
				pw = strings.TrimSpace(string(raw))
			}
		}
		if again {
			// A second run of the installer: the first one may have stopped
			// after it made this login, before it showed the password.
			u, err := store.GetUser(ctx, username)
			switch {
			case errors.Is(err, panelauth.ErrUnknownUser):
			case err != nil:
				return err
			case u.Role != role:
				return fmt.Errorf("the login %s is a login of another kind; choose another name", username)
			case u.TwoFactor:
				// Somebody has signed in with it: it keeps its password.
				return json.NewEncoder(out).Encode(map[string]string{"username": username, "role": role, "password": "kept"})
			default:
				if err := store.SetUserPassword(ctx, username, pw, ""); err != nil {
					return err
				}
				return json.NewEncoder(out).Encode(map[string]string{"username": username, "role": role})
			}
		}
		totpSecret, err := store.CreateUser(ctx, username, role, owner, pw, allowCIDR)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(map[string]string{
			"username": username,
			"role":     role,
			"totp_uri": panelauth.TOTPURI("CocoPanel", username, totpSecret),
		})
	case "backup-db":
		return store.BackupTo(ctx, dest)
	case "account-settings":
		set, err := panelapi.ExportSettings(ctx, store, account)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(set)
	default:
		staticFS, err := embeddedStaticFS()
		if err != nil {
			return err
		}
		extraIPs, err := panelapi.ParseIPList(publicIPs)
		if err != nil {
			return fmt.Errorf("-public-ip: %w", err)
		}
		challengeDir := ""
		if acmeWebroot != "" {
			challengeDir = filepath.Join(acmeWebroot, ".well-known", "acme-challenge")
			if err := os.MkdirAll(challengeDir, 0o755); err != nil {
				return fmt.Errorf("-acme-webroot: %w", err)
			}
		}
		// The installer sets this where the distribution's PHP is not 8.4.
		defaultPHP := strings.TrimSpace(os.Getenv("COCO_DEFAULT_PHP"))
		if defaultPHP != "" && !panelapi.ValidDefaultPHP(defaultPHP) {
			fmt.Fprintf(os.Stderr, "ignoring COCO_DEFAULT_PHP=%q: not a PHP version such as 8.3\n", defaultPHP)
			defaultPHP = ""
		}
		apiSrv, err := panelapi.NewServer(panelapi.Config{
			Auth:        store,
			AgentSocket: agentSocket,
			DefaultPHP:  defaultPHP,
			IdentityDir: identityDir,
			StaticFS:    staticFS,
			// systemd sends stderr to the journal, where coco-guard reads it.
			AuthEvents:       os.Stderr,
			GuardSocket:      guardSocket,
			LocalIPs:         panelapi.LocalIPsWith(extraIPs),
			ACMEChallengeDir: challengeDir,
			IncomingDir:      incomingDir,
			ACMEHTTPClient:   &http.Client{Timeout: 60 * time.Second},
		})
		if err != nil {
			return err
		}
		if err := store.ForgetDeletedAccounts(ctx); err != nil {
			fmt.Fprintln(os.Stderr, "forgetting deleted accounts:", err)
		}
		if challengeDir != "" {
			go apiSrv.RunCertRenewals(ctx)
		}
		go apiSrv.RunAlerts(ctx)
		go apiSrv.RunProxiedSites(ctx)
		go apiSrv.RunUpstreamBlocks(ctx)
		go apiSrv.RunDNSSECRollovers(ctx)
		srv := http.Server{
			Addr:              listen,
			Handler:           apiSrv.Handler(),
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       15 * time.Second,
			WriteTimeout:      75 * time.Second,
			IdleTimeout:       60 * time.Second,
			MaxHeaderBytes:    64 << 10,
			TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS12},
		}
		if socketMode {
			if listen != "" || cert != "" || key != "" {
				return errors.New("choose TLS or systemd socket transport, not both")
			}
			return serveManagementSocket(&srv)
		}
		if listen == "" || cert == "" || key == "" {
			return errors.New("serve requires -listen, -cert, and -key or -systemd-socket")
		}
		return srv.ListenAndServeTLS(cert, key)
	}
}

func main() {
	if name, args, ok := compatCommand(os.Args); ok {
		os.Exit(runCommand(name, args))
	}
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		if len(os.Args) > 1 && os.Args[1] == "ingest-mail-report" {
			if errors.Is(err, panelapi.ErrInvalidReportMail) {
				os.Exit(65)
			}
			os.Exit(75)
		}
		os.Exit(1)
	}
}
