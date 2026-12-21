package panelapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/coco-panel/cocopanel/internal/agentclient"
	"github.com/coco-panel/cocopanel/internal/panelauth"
)

// The agent writes every change down under its number (Generation) before
// it makes it, and refuses a number that another change has had. A change
// that failed has used its number up, and so has one that came at the same
// moment. Without care, the account would then refuse everything until the
// very same request went through.

// nextNumber is the number to try after the agent refused one; 0 when it
// refused something else.
func nextNumber(err error, used int64) int64 {
	var no *agentclient.Rejected
	if !errors.As(err, &no) {
		return 0
	}
	if no.Reason == "conflicting operation at existing generation" {
		return used + 1
	}
	// The agent is ahead, as after the panel's data was restored, or when
	// the name of a deleted account is used again.
	var last int64
	if _, err := fmt.Sscanf(no.Reason, "stale generation; the last one was %d", &last); err == nil && last >= used {
		return last + 1
	}
	return 0
}

type agentCall func(ctx context.Context, socket string, req any) (agentclient.Response, error)

func (s *Server) numbered(apply agentCall) agentCall {
	return func(ctx context.Context, socket string, req any) (agentclient.Response, error) {
		return Numbered(s.cfg.Auth, func(ctx context.Context, req any) (agentclient.Response, error) {
			return apply(ctx, socket, req)
		})(ctx, req)
	}
}

// Numbered passes requests on, remembers the numbers they used up, and
// sends one again under the next number when its own was taken.
func Numbered(store *panelauth.Store, apply ApplyFunc) ApplyFunc {
	return func(ctx context.Context, req any) (agentclient.Response, error) {
		resp, err := apply(ctx, req)
		for try := 0; err != nil; try++ {
			raw, _ := json.Marshal(req)
			var n struct {
				Account    string
				Generation int64
			}
			if json.Unmarshal(raw, &n) != nil || n.Account == "" || n.Generation < 1 {
				return resp, err
			}
			_ = store.UseGeneration(ctx, n.Account, n.Generation)
			next := nextNumber(err, n.Generation)
			if next == 0 || try == 5 {
				return resp, err
			}
			fields := map[string]json.RawMessage{}
			_ = json.Unmarshal(raw, &fields)
			fields["Generation"], _ = json.Marshal(next)
			req = fields
			if resp, err = apply(ctx, req); err == nil {
				_ = store.UseGeneration(ctx, n.Account, next)
			}
		}
		return resp, nil
	}
}
