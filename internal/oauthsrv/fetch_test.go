package oauthsrv

import (
	"crypto/x509"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"

	"github.com/aurimasniekis/go-x/netpolicy"
)

func TestFetchMetadataDocument(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/redirect":
			http.Redirect(w, r, "/ok", http.StatusFound)
		case "/big":
			_, _ = io.WriteString(w, strings.Repeat("a", maxMetadataSize+1))
		case "/missing":
			http.NotFound(w, r)
		default:
			_, _ = io.WriteString(w, r.UserAgent())
		}
	}))
	defer srv.Close()
	local := netpolicy.Policy{
		AllowPrefixes: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")},
		ExtraRoots:    []*x509.Certificate{srv.Certificate()},
	}
	get := func(p netpolicy.Policy, raw string) (string, error) {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		client := p.Client(0)
		defer client.CloseIdleConnections()
		s := &Service{Opts: Options{FetchPolicy: p}, http: client}
		body, err := s.fetch(t.Context(), u)
		if err != nil {
			return "", err
		}
		defer body.Close()
		b, err := io.ReadAll(body)
		return string(b), err
	}
	if got, err := get(local, srv.URL+"/ok"); err != nil || got != "PlayHead/1" {
		t.Fatalf("%q %v", got, err)
	}
	for _, path := range []string{"/redirect", "/big", "/missing"} {
		if _, err := get(local, srv.URL+path); err == nil {
			t.Errorf("%s fetched", path)
		}
	}
	public := netpolicy.Policy{ExtraRoots: local.ExtraRoots}
	for _, raw := range []string{srv.URL + "/ok", "https://localhost./x", "https://169.254.169.254/x", "https://10.0.0.1/x",
		"https://[2606:4700:4700::1111%25eth0]/x"} {
		if _, err := get(public, raw); err == nil {
			t.Errorf("%s fetched", raw)
		}
	}
}
