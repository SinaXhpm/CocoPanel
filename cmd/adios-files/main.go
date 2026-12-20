// adios-files is the file manager's hands: one small service per hosting
// account, run as the account's own user in the account's slice, with the
// rest of the system read-only and other homes hidden.
//
//	adios-files serve --home DIR [--idle 90s]
//
// serves the account's files over HTTP on the socket systemd passes in
// (adios-files-<account>.socket). Only the panel's user can connect to it;
// the panel has checked the login and what it may do. The service starts
// with the first request and ends when nothing has happened for a while, so
// an account that does not use its files costs no memory.
//
//	adios-files run --home DIR < request.json
//
// does one operation, such as {"op":"empty-trash","older_than":1700000000},
// and prints its result as JSON. Errors go to stderr with exit status 1.
//
// What the operations do is in internal/filemgr.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"runtime/debug"
	"strconv"
	"syscall"
	"time"

	"github.com/adios-panel/adiospanel/internal/filemgr"
)

func main() {
	if err := run(os.Args[1:], os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(args []string, in io.Reader, out io.Writer) error {
	if len(args) == 0 {
		return errors.New("expected serve or run")
	}
	f := flag.NewFlagSet(args[0], flag.ContinueOnError)
	home := f.String("home", "", "the account's home folder")
	idle := f.Duration("idle", 90*time.Second, "end after this long without a request")
	if err := f.Parse(args[1:]); err != nil {
		return err
	}
	if f.NArg() != 0 {
		return errors.New("unexpected argument " + f.Arg(0))
	}
	switch args[0] {
	case "run":
		return once(*home, in, out)
	case "serve":
		l, err := activated()
		if err != nil {
			return err
		}
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
		defer stop()
		return serve(ctx, *home, l, *idle)
	}
	return errors.New("expected serve or run")
}

func once(home string, in io.Reader, out io.Writer) error {
	m, err := filemgr.Open(home)
	if err != nil {
		return err
	}
	defer m.Close()
	var req filemgr.Request
	dec := json.NewDecoder(io.LimitReader(in, 2<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	res, err := filemgr.NewServer(m).Run(ctx, req)
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(res)
}

// activated is the listening socket systemd passes as file 3.
func activated() (net.Listener, error) {
	if os.Getenv("LISTEN_PID") != strconv.Itoa(os.Getpid()) || os.Getenv("LISTEN_FDS") != "1" {
		return nil, errors.New("serve is started by systemd, with one socket")
	}
	file := os.NewFile(3, "files.sock")
	if file == nil {
		return nil, errors.New("the socket is missing")
	}
	defer file.Close()
	l, err := net.FileListener(file)
	if err != nil {
		return nil, err
	}
	if l.Addr().Network() != "unix" {
		l.Close()
		return nil, errors.New("the socket must be a Unix socket")
	}
	if u, ok := l.(*net.UnixListener); ok {
		// The path belongs to systemd, which keeps listening on it.
		u.SetUnlinkOnClose(false)
	}
	return l, nil
}

func serve(ctx context.Context, home string, l net.Listener, idle time.Duration) error {
	if err := harden(); err != nil {
		return err
	}
	// The account's memory limit is shared with its sites.
	debug.SetGCPercent(50)
	debug.SetMemoryLimit(192 << 20)
	m, err := filemgr.Open(home)
	if err != nil {
		return err
	}
	defer m.Close()
	s := filemgr.NewServer(m)
	go s.CleanUp()
	srv := &http.Server{Handler: s, ReadHeaderTimeout: 10 * time.Second, MaxHeaderBytes: 64 << 10,
		ErrorLog: log.New(os.Stderr, "", 0)}
	done := make(chan error, 1)
	go func() { done <- srv.Serve(l) }()
	tick := time.NewTicker(min(idle/4+time.Millisecond, 5*time.Second))
	defer tick.Stop()
	for {
		select {
		case err := <-done:
			return err
		case <-ctx.Done():
			// The server stops, or the account is suspended.
			s.Close()
			end, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = srv.Shutdown(end)
			return nil
		case <-tick.C:
			if s.Idle() < idle {
				continue
			}
			// Requests that arrive from here on wait in the socket, and
			// systemd starts the service again for them. One that just made
			// it in is answered, and the job it may have started finishes.
			end, cancel := context.WithTimeout(context.Background(), time.Hour)
			defer cancel()
			_ = srv.Shutdown(end)
			s.Drain()
			return nil
		}
	}
}
