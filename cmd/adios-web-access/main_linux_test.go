package main

import (
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func TestConflictingConcurrentChanges(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0711); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "701")
	start := make(chan struct{})
	var wg sync.WaitGroup
	var results [2]error
	for i := range results {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			results[i] = change(dir, path, 1, i == 1)
		}()
	}
	close(start)
	wg.Wait()
	if (results[0] == nil) == (results[1] == nil) {
		t.Fatalf("expected one winner: %v", results)
	}
	state, err := readRecord(path)
	if err != nil || state.Generation != 1 || state.Enabled != (results[1] == nil) {
		t.Fatalf("record does not match acknowledged result: %+v, %v", state, err)
	}
}
