// Package quotaclient submits tenant limits to the local provisioning agent.
package quotaclient

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"path/filepath"
	"time"
)

type Request struct {
	Account    string
	Plan       string
	Generation int64
	Billing    *Binding `json:",omitempty"`
}

// Binding pins a billing operation to the reseller and published disk limit.
type Binding struct {
	Owner   string
	DiskMiB uint32
}

func Apply(ctx context.Context, socket string, req Request) error {
	if !filepath.IsAbs(socket) || req.Account == "" || req.Plan == "" || req.Generation < 1 {
		return errors.New("absolute socket path, account, plan and positive generation required")
	}
	ctx, cancel := context.WithTimeout(ctx, 55*time.Second)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(ctx, "unix", socket)
	if err != nil {
		return err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	if err := json.NewEncoder(conn).Encode(req); err != nil {
		return err
	}
	if err := conn.(*net.UnixConn).CloseWrite(); err != nil {
		return err
	}
	data, err := io.ReadAll(io.LimitReader(conn, 129))
	if err != nil {
		return err
	}
	var reply struct{ OK bool }
	if len(data) > 128 || json.Unmarshal(data, &reply) != nil || !reply.OK {
		return errors.New("agent did not confirm quota application")
	}
	return nil
}
