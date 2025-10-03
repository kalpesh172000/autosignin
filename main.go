package main

import (
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"
)

// Minimal endpoint that returns an auto-post HTML form to AWS's SAML endpoint.
// You supply a base64-encoded SAML assertion via env var or query param.

func mustGetEnv(key string) string {
	val := strings.TrimSpace(os.Getenv(key))
	if val == "" {
		log.Fatalf("missing required env var %s", key)
	}
	return val
}

func samlLoginHandler(w http.ResponseWriter, r *http.Request) {
	// Prefer query param over env var so caller can supply different assertions
	base64SAML := strings.TrimSpace(r.URL.Query().Get("saml"))
	if base64SAML == "" {
		base64SAML = strings.TrimSpace(os.Getenv("BASE64_SAML_ASSERTION"))
	}
	if base64SAML == "" {
		http.Error(w, "missing SAML assertion: provide ?saml=BASE64 or BASE64_SAML_ASSERTION env", http.StatusBadRequest)
		return
	}

	relay := os.Getenv("RELAY_STATE")
	if relay == "" {
		relay = "https://console.aws.amazon.com/console/home"
	}

	html := fmt.Sprintf(`<!doctype html>
<html><body>
<form id="s" action="https://signin.aws.amazon.com/saml" method="post">
  <input type="hidden" name="SAMLResponse" value="%s"/>
  <input type="hidden" name="RelayState" value="%s"/>
</form>
<script>document.getElementById('s').submit();</script>
</body></html>`, base64SAML, relay)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write([]byte(html))
}

func main() {
	http.HandleFunc("/saml-login", samlLoginHandler)
	addr := ":8080"
	if v := strings.TrimSpace(os.Getenv("PORT")); v != "" {
		addr = ":" + v
	}
	log.Printf("listening on %s", addr)
	if err := http.ListenAndServe(addr, nil); err != nil {
		log.Fatal(err)
	}
}
