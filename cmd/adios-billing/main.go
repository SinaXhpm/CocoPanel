// adios-billing serves the reconciled billing inventory over TLS.
package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/adios-panel/adiospanel/billing"
	"github.com/adios-panel/adiospanel/internal/billingstore"
	"github.com/adios-panel/adiospanel/internal/quotaclient"
)

func run(args []string) error {
	if len(args) == 0 {
		return errors.New("expected publish, issue, revoke, serve, backup-db, whmcs-connect or apply-quota")
	}
	command := args[0]
	f := flag.NewFlagSet(command, flag.ContinueOnError)
	if command == "apply-quota" {
		socket := f.String("socket", "/run/adios-quota.sock", "quota agent Unix socket")
		var req quotaclient.Request
		f.StringVar(&req.Account, "account", "", "tenant account")
		f.StringVar(&req.Plan, "plan", "", "quota plan")
		f.Int64Var(&req.Generation, "generation", 0, "positive per-account generation")
		if err := f.Parse(args[1:]); err != nil {
			return err
		}
		if f.NArg() != 0 {
			return errors.New("unexpected positional arguments")
		}
		return quotaclient.Apply(context.Background(), *socket, req)
	}
	dir := f.String("state", "", "private state directory")
	var protocol, owner, network, commands, expires, listen, cert, key, dest, whmcsURL, serverName, hostName, serverIP string
	var socketMode, fullLifecycle bool
	var quotaSocket, agentSocket, identityDir string
	switch command {
	case "serve":
		f.StringVar(&quotaSocket, "quota-socket", "", "enable quota-backed package changes through this Unix socket")
		f.StringVar(&agentSocket, "agent-socket", "", "enable full account lifecycle provisioning through adios-agent Unix socket")
		f.StringVar(&identityDir, "identity-dir", "", "adios-account-id state directory for immutable UID/project allocation")
		f.BoolVar(&socketMode, "systemd-socket", false, "serve the private management nginx Unix socket supplied by systemd")
		f.StringVar(&listen, "listen", "", "TLS listener address")
		f.StringVar(&cert, "cert", "", "PEM certificate chain")
		f.StringVar(&key, "key", "", "PEM private key")
	case "issue", "revoke":
		f.StringVar(&owner, "owner", "", "reseller username")
	case "backup-db":
		f.StringVar(&dest, "dest", "", "destination SQLite snapshot file")
	case "whmcs-connect":
		f.StringVar(&owner, "owner", "", "reseller username")
		f.StringVar(&network, "cidr", "", "billing client network")
		f.StringVar(&expires, "expires", "", "RFC3339 expiry")
		f.StringVar(&whmcsURL, "whmcs-url", "", "official WHMCS API URL (https://.../includes/api.php)")
		f.StringVar(&serverName, "server-name", "", "WHMCS display name")
		f.StringVar(&hostName, "hostname", "", "panel public hostname")
		f.StringVar(&serverIP, "ip", "", "panel public IP")
		f.BoolVar(&fullLifecycle, "full-lifecycle", false, "grant full provisioning commands in addition to read/package grants")
	case "publish":
	default:
		return errors.New("unknown subcommand")
	}
	if command != "publish" && command != "backup-db" {
		f.StringVar(&protocol, "protocol", "", "whm or directadmin")
	}
	if command == "issue" {
		f.StringVar(&network, "cidr", "", "billing client network")
		f.StringVar(&commands, "commands", "", "comma-separated billing commands")
		f.StringVar(&expires, "expires", "", "RFC3339 expiry")
	}
	if err := f.Parse(args[1:]); err != nil {
		return err
	}
	if f.NArg() != 0 {
		return errors.New("unexpected positional argument")
	}
	if command != "publish" && command != "backup-db" && protocol != "whm" && protocol != "directadmin" {
		return errors.New("select whm or directadmin")
	}
	store, err := billingstore.Open(*dir)
	if err != nil {
		return err
	}
	defer store.Close()
	ctx := context.Background()
	switch command {
	case "publish":
		var snapshot billingstore.Snapshot
		const max = 64 << 20
		reader := &io.LimitedReader{R: os.Stdin, N: max + 1}
		decoder := json.NewDecoder(reader)
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&snapshot); err != nil {
			return err
		}
		if decoder.Decode(new(any)) != io.EOF || reader.N == 0 {
			return errors.New("expected one inventory snapshot within 64 MiB")
		}
		return store.Publish(ctx, snapshot)
	case "issue":
		prefix, err := netip.ParsePrefix(network)
		if err != nil {
			return err
		}
		until, err := time.Parse(time.RFC3339, expires)
		if err != nil {
			return err
		}
		cmdList := strings.Split(commands, ",")
		if commands == "all" {
			cmdList = billingstore.AllWHMCSCommands(protocol)
		} else if commands == "" || commands == "default" {
			cmdList = billingstore.DefaultCommands(protocol)
		}
		token, err := store.Issue(ctx, owner, protocol, prefix, until, cmdList)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(os.Stdout, token)
		return err
	case "revoke":
		if owner == "" {
			return errors.New("reseller username required")
		}
		return store.Revoke(ctx, owner, protocol)
	case "backup-db":
		return store.BackupTo(ctx, dest)
	case "whmcs-connect":
		prefix, err := netip.ParsePrefix(network)
		if err != nil {
			return err
		}
		until := time.Now().Add(365 * 24 * time.Hour)
		if expires != "" {
			until, err = time.Parse(time.RFC3339, expires)
			if err != nil {
				return err
			}
		}
		apiID := strings.TrimSpace(os.Getenv("WHMCS_API_IDENTIFIER"))
		apiSecret := strings.TrimSpace(os.Getenv("WHMCS_API_SECRET"))
		if apiID == "" || apiSecret == "" {
			var creds struct {
				Identifier string `json:"identifier"`
				Secret     string `json:"secret"`
			}
			dec := json.NewDecoder(&io.LimitedReader{R: os.Stdin, N: 4096})
			dec.DisallowUnknownFields()
			if err := dec.Decode(&creds); err == nil {
				if apiID == "" {
					apiID = strings.TrimSpace(creds.Identifier)
				}
				if apiSecret == "" {
					apiSecret = strings.TrimSpace(creds.Secret)
				}
			}
		}
		conn, err := billing.NewWHMCSConnector(billing.WHMCSConfig{
			Endpoint:   whmcsURL,
			Identifier: apiID,
			Secret:     apiSecret,
		})
		if err != nil {
			return err
		}
		grants := billingstore.DefaultCommands(protocol)
		if fullLifecycle {
			grants = billingstore.AllWHMCSCommands(protocol)
		}
		token, err := store.Issue(ctx, owner, protocol, prefix, until, grants)
		if err != nil {
			return err
		}
		res, err := conn.SyncServerConnection(ctx, billing.WHMCSSyncRequest{
			ServerName: serverName,
			Hostname:   hostName,
			IPAddress:  serverIP,
			Protocol:   protocol,
			Owner:      owner,
			AccessHash: token,
		})
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(res)
	default:
		handler := billing.WHM(store.Authorize)
		store.QuotaSocket = quotaSocket
		store.AgentSocket = agentSocket
		store.IdentityDir = identityDir
		if protocol == "directadmin" {
			handler = billing.DirectAdmin(store.Authorize)
		}
		srv := http.Server{Addr: listen, Handler: handler, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 75 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 64 << 10, TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12}}
		if socketMode {
			if listen != "" || cert != "" || key != "" {
				return errors.New("choose one listener transport")
			}
			return serveManagementSocket(&srv)
		}
		if listen == "" || cert == "" || key == "" {
			return errors.New("serve requires listen, cert and key")
		}
		return srv.ListenAndServeTLS(cert, key)
	}
}
func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
