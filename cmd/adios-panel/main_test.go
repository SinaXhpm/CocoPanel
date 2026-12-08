package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestEmbeddedStaticAssetsStrictCSPAndProxyValidation(t *testing.T) {
	staticFS, err := embeddedStaticFS()
	if err != nil {
		t.Fatal(err)
	}
	f, err := staticFS.Open("index.html")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	htmlBytes, err := io.ReadAll(f)
	if err != nil {
		t.Fatal(err)
	}
	html := string(htmlBytes)
	if !strings.Contains(html, "<script src=\"/app.js\"></script>") {
		t.Fatal("expected external strict-CSP script tag")
	}
	if strings.Contains(html, "<script>") || strings.Contains(html, "style=") {
		t.Fatal("embedded HTML must avoid inline script and style attributes under strict CSP")
	}

	wrapped := wrapManagementProxy(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(r.RemoteAddr))
	}))

	badReq := httptest.NewRequest("GET", "/api/v1/health", nil)
	badRec := httptest.NewRecorder()
	wrapped.ServeHTTP(badRec, badReq)
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when X-Adios-Client-IP missing, got %d", badRec.Code)
	}

	okReq := httptest.NewRequest("GET", "/api/v1/health", nil)
	okReq.Header.Set("X-Adios-Client-IP", "203.0.113.5")
	okRec := httptest.NewRecorder()
	wrapped.ServeHTTP(okRec, okReq)
	if okRec.Code != http.StatusOK || okRec.Body.String() != "203.0.113.5:0" {
		t.Fatalf("unexpected proxy rewrite result: %d %q", okRec.Code, okRec.Body.String())
	}
}
