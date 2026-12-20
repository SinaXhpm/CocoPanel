package main

import (
	"bytes"
	"math"
	"reflect"
	"strings"
	"testing"
)

func sample() request {
	pin := int32(1)
	return request{1024, 160, []account{
		{"alice", 640, 64, []pool{
			{"8.3", 320, 32, 96, 10, nil},
			{"8.4", 256, 64, 64, 2, nil},
		}},
		{"bob", 224, 32, []pool{{"8.4", 192, 32, 64, 8, &pin}}},
	}}
}

func TestSizing(t *testing.T) {
	got, err := plan(sample())
	want := []settings{{"alice", "8.3", "ondemand", 3}, {"alice", "8.4", "ondemand", 2}, {"bob", "8.4", "ondemand", 1}}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v (%v), want %+v", got, err, want)
	}
}

func TestRejectInvalidPlans(t *testing.T) {
	for name, change := range map[string]func(*request){
		"host overcommit":            func(r *request) { r.HostMiB-- },
		"account overcommit":         func(r *request) { r.Accounts[0].ReserveMiB++ },
		"duplicate account":          func(r *request) { r.Accounts[1].Name = "alice" },
		"duplicate version":          func(r *request) { r.Accounts[0].Pools[0].PHPVersion = "8.4" },
		"insufficient worker memory": func(r *request) { r.Accounts[0].Pools[0].WorkerMiB = 289 },
		"zero worker estimate":       func(r *request) { r.Accounts[0].Pools[1].WorkerMiB = 0 },
		"impossible pin":             func(r *request) { *r.Accounts[1].Pools[0].PinnedChildren = 3 },
		"negative budget":            func(r *request) { r.Accounts[0].Pools[0].BudgetMiB = -1 },
		"sum overflow":               func(r *request) { r.HostMiB = math.MaxInt64; r.Accounts[1].LimitMiB = math.MaxInt64 - 256 },
	} {
		t.Run(name, func(t *testing.T) {
			r := sample()
			change(&r)
			if rows, err := plan(r); err == nil || rows != nil {
				t.Fatalf("returned partial or accepted plan: %v %v", rows, err)
			}
		})
	}
}

func TestInputContract(t *testing.T) {
	const empty = `{"hostMiB":128,"reserveMiB":64,"accounts":[]}`
	for _, invalid := range []string{empty + empty, strings.Repeat(" ", 1<<20) + empty, `{"hostMiB":128,"reserveMiB":64,"accounts":[],"extra":1}`, `{}`} {
		var out bytes.Buffer
		if err := run(strings.NewReader(invalid), &out); err == nil || out.Len() != 0 {
			t.Fatal("expected rejection without output")
		}
	}
	var out bytes.Buffer
	if err := run(strings.NewReader(empty), &out); err != nil || out.String() != "[]\n" {
		t.Fatalf("%v %q", err, out.String())
	}
}
