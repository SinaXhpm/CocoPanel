// adios-fpm-plan sizes PHP-FPM pools from measured memory requirements.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
)

type request struct {
	HostMiB    int64     `json:"hostMiB"`
	ReserveMiB int64     `json:"reserveMiB"`
	Accounts   []account `json:"accounts"`
}

type account struct {
	Name       string `json:"name"`
	LimitMiB   int64  `json:"limitMiB"`
	ReserveMiB int64  `json:"reserveMiB"`
	Pools      []pool `json:"pools"`
}

type pool struct {
	PHPVersion     string `json:"phpVersion"`
	BudgetMiB      int64  `json:"budgetMiB"`
	ReserveMiB     int64  `json:"reserveMiB"`
	WorkerMiB      int64  `json:"workerMiB"`
	ConcurrencyCap int32  `json:"concurrencyCap"`
	PinnedChildren *int32 `json:"pinnedMaxChildren,omitempty"`
}

type settings struct {
	Account     string `json:"account"`
	PHPVersion  string `json:"phpVersion"`
	Manager     string `json:"pm"`
	MaxChildren int32  `json:"pm.max_children"`
}

var accountName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$`)
var phpVersion = regexp.MustCompile(`^[1-9][0-9]?\.(0|[1-9][0-9]?)$`)

func sizePool(p pool) (int32, error) {
	if !phpVersion.MatchString(p.PHPVersion) || p.ReserveMiB < 1 || p.ReserveMiB >= p.BudgetMiB || p.WorkerMiB < 1 || p.ConcurrencyCap < 1 {
		return 0, errors.New("expected a PHP major.minor version, a budget above the reserve, and positive worker size and concurrency cap")
	}
	capacity := min((p.BudgetMiB-p.ReserveMiB)/p.WorkerMiB, int64(p.ConcurrencyCap))
	if capacity == 0 {
		return 0, errors.New("pool cannot fit one measured worker")
	}
	if p.PinnedChildren != nil {
		if *p.PinnedChildren < 1 || int64(*p.PinnedChildren) > capacity {
			return 0, errors.New("pinned worker count exceeds the permitted range")
		}
		return *p.PinnedChildren, nil
	}
	return int32(capacity), nil
}

func plan(r request) ([]settings, error) {
	if r.ReserveMiB < 1 || r.HostMiB <= r.ReserveMiB {
		return nil, errors.New("host memory must exceed its positive reserve")
	}
	if r.Accounts == nil {
		return nil, errors.New("accounts must be an explicit array")
	}
	// Subtract each allocation only after checking it against the remainder.
	// Even an oversized input cannot wrap the total past a memory ceiling.
	hostRemaining := r.HostMiB - r.ReserveMiB
	seenAccounts := make(map[string]bool)
	result := make([]settings, 0)
	for _, a := range r.Accounts {
		if !accountName.MatchString(a.Name) || seenAccounts[a.Name] {
			return nil, fmt.Errorf("invalid or duplicate account %q", a.Name)
		}
		seenAccounts[a.Name] = true
		if a.ReserveMiB < 1 || a.LimitMiB < a.ReserveMiB || a.LimitMiB > hostRemaining {
			return nil, fmt.Errorf("account %q exceeds the available host budget or has an invalid reserve", a.Name)
		}
		hostRemaining -= a.LimitMiB
		if a.Pools == nil {
			return nil, fmt.Errorf("account %q needs an explicit pools array", a.Name)
		}
		accountRemaining := a.LimitMiB - a.ReserveMiB
		versions := make(map[string]bool)
		for _, p := range a.Pools {
			if p.BudgetMiB > accountRemaining {
				return nil, fmt.Errorf("account %q PHP %q exceeds the remaining account budget", a.Name, p.PHPVersion)
			}
			if versions[p.PHPVersion] {
				return nil, fmt.Errorf("account %q repeats PHP pool %q", a.Name, p.PHPVersion)
			}
			children, err := sizePool(p)
			if err != nil {
				return nil, fmt.Errorf("account %q PHP %q: %w", a.Name, p.PHPVersion, err)
			}
			versions[p.PHPVersion] = true
			accountRemaining -= p.BudgetMiB
			result = append(result, settings{a.Name, p.PHPVersion, "ondemand", children})
		}
	}
	return result, nil
}

func run(in io.Reader, out io.Writer) error {
	const maxBytes = 1 << 20
	buf, err := io.ReadAll(io.LimitReader(in, maxBytes+1))
	if err != nil {
		return err
	}
	if len(buf) > maxBytes {
		return errors.New("input exceeds 1 MiB")
	}
	decoder := json.NewDecoder(bytes.NewReader(buf))
	decoder.DisallowUnknownFields()
	var r request
	if err := decoder.Decode(&r); err != nil {
		return err
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return errors.New("expected exactly one JSON plan")
	}
	rows, err := plan(r)
	if err != nil {
		return err
	}
	encoder := json.NewEncoder(out)
	encoder.SetIndent("", "  ")
	return encoder.Encode(rows)
}

func main() {
	if len(os.Args) != 1 {
		fmt.Fprintln(os.Stderr, "usage: adios-fpm-plan < budgets.json")
		os.Exit(2)
	}
	if err := run(os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
