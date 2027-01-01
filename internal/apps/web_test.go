package apps

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
)

func TestPageStatus(t *testing.T) {
	var host string
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host = r.Host
		switch r.URL.Path {
		case "/moved":
			http.Redirect(w, r, "https://elsewhere.example/", http.StatusFound)
		case "/broken":
			w.WriteHeader(http.StatusInternalServerError)
		case "/died":
			_, _ = io.WriteString(w, "<html><br />\n<b>Fatal error</b>:  Uncaught Error in /x.php")
		case "/cut":
			w.Header().Set("Content-Length", "100")
			_, _ = io.WriteString(w, "short")
		}
	})
	plain, secure := httptest.NewServer(http.NotFoundHandler()), httptest.NewTLSServer(h)
	defer plain.Close()
	defer secure.Close()
	s := Site{Name: "shop.example", Listen: []Listen{{Addr: netip.MustParseAddrPort(plain.Listener.Addr().String())}, {Addr: netip.MustParseAddrPort(secure.Listener.Addr().String()), TLS: true}}}
	for uri, want := range map[string]int{"/": 200, "/moved": 302, "/broken": 500, "/died": 0, "/cut": 0} {
		if got := PageStatus(t.Context(), "test", s, uri); got != want {
			t.Errorf("%s: %d, want %d", uri, got, want)
		}
	}
	if host != "shop.example" {
		t.Errorf("host %q", host)
	}
	// Neither another machine nor a port nobody listens on is a site that is broken or works.
	for _, addr := range []string{"192.0.2.1:80", "127.0.0.1:1"} {
		if got := PageStatus(t.Context(), "test", Site{Name: "x.example", Listen: []Listen{{Addr: netip.MustParseAddrPort(addr)}}}, "/"); got != 0 {
			t.Errorf("%s: %d", addr, got)
		}
	}
}
