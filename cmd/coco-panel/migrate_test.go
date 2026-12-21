package main

import (
	"strings"
	"testing"

	"github.com/coco-panel/cocopanel/internal/panelapi"
)

// The report of a migration names every part of the settings it put back.
func TestSettingNotesNameEveryPart(t *testing.T) {
	for _, p := range panelapi.SettingParts() {
		if settingWords[p] == "" {
			t.Errorf("the report has no words for the settings part %q", p)
		}
	}
	got := strings.Join(settingNotes([]panelapi.SettingRestore{
		{Part: "webdisk", Name: "laptop", Restored: true},
		{Part: "webdisk", Name: "phone", Restored: true},
		{Part: "files", Name: "alice", Restored: true},
		{Part: "webdisk", Name: "tv", Error: "another account has a Web Disk login of this name"},
	}), "|")
	want := "Web Disk logins: 2 put back|file manager preferences: 1 put back|Web Disk logins, tv: another account has a Web Disk login of this name"
	if got != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
}
