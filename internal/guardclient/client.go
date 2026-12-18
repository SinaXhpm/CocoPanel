// Package guardclient talks to the adios-guard control socket: one JSON
// request line, one JSON reply line.
package guardclient

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"time"
)

const maxReply = 4 << 20

// ErrReplyTooLarge: the reply passed the 4 MiB limit. Asking for fewer
// incidents helps.
var ErrReplyTooLarge = errors.New("guard reply exceeds safety limit")

// Call sends req and returns the reply. A reply with "ok": false becomes an
// error carrying the guard's message.
func Call(ctx context.Context, socket string, req any) (json.RawMessage, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(ctx, "unix", socket)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	line, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	if _, err := conn.Write(append(line, '\n')); err != nil {
		return nil, err
	}
	reply, err := bufio.NewReaderSize(io.LimitReader(conn, maxReply+1), 64<<10).ReadBytes('\n')
	if err != nil && !(errors.Is(err, io.EOF) && len(reply) > 0) {
		return nil, err
	}
	if len(reply) > maxReply {
		return nil, ErrReplyTooLarge
	}
	var head struct {
		OK    bool   `json:"ok"`
		Error string `json:"error"`
	}
	if err := json.Unmarshal(reply, &head); err != nil {
		return nil, errors.New("malformed guard reply")
	}
	if !head.OK {
		if head.Error == "" {
			head.Error = "guard rejected the request"
		}
		return nil, errors.New(head.Error)
	}
	return json.RawMessage(reply), nil
}
