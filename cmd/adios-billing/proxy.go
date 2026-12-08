package main

import (
	"errors"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strconv"
)

// Only the selected management proxy may write to the systemd socket.
// The public TLS listener always authenticates against the TCP peer address.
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
		return errors.New("activation requires a filesystem Unix stream socket")
	}
	info, err := os.Lstat(addr.Name)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSocket == 0 || info.Mode().Perm()&0007 != 0 {
		return errors.New("socket access must be restricted to the management proxy")
	}
	handler := srv.Handler
	srv.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		values := r.Header.Values("X-Adios-Client-IP")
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
		r.Header.Del("X-Adios-Client-IP")
		handler.ServeHTTP(w, r)
	})
	return srv.Serve(listener)
}
