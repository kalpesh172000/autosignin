package main

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	saml2 "github.com/crewjam/saml"
	"github.com/russellhaering/goxmldsig"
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

func loadPrivateKey(pemPath string) (*rsa.PrivateKey, error) {
	b, err := os.ReadFile(pemPath)
	if err != nil {
		return nil, fmt.Errorf("read key: %w", err)
	}
	block, _ := pem.Decode(b)
	if block == nil {
		return nil, fmt.Errorf("no PEM data in %s", pemPath)
	}
	if k, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return k, nil
	}
	pk, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse pkcs8: %w", err)
	}
	rsaKey, ok := pk.(*rsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("not an RSA private key")
	}
	return rsaKey, nil
}

func loadCertificate(pemPath string) (*x509.Certificate, error) {
	b, err := os.ReadFile(pemPath)
	if err != nil {
		return nil, fmt.Errorf("read cert: %w", err)
	}
	block, _ := pem.Decode(b)
	if block == nil {
		return nil, fmt.Errorf("no PEM data in %s", pemPath)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse cert: %w", err)
	}
	return cert, nil
}

func buildSignedSAMLResponse(roleArn, principalArn, issuer, subjectNameID string, ttl time.Duration, key *rsa.PrivateKey, cert *x509.Certificate) (string, error) {
	now := time.Now().UTC()
	notBefore := now.Add(-30 * time.Second)
	notOnOrAfter := now.Add(ttl)

	assertion := saml2.Assertion{
		ID:           saml2.NewID(),
		IssueInstant: now,
		Issuer:       saml2.Issuer{Value: issuer},
		Subject: &saml2.Subject{
			NameID: &saml2.NameID{Format: "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified", Value: subjectNameID},
			SubjectConfirmations: []saml2.SubjectConfirmation{
				{Method: saml2.MethodBearer, SubjectConfirmationData: &saml2.SubjectConfirmationData{NotOnOrAfter: notOnOrAfter, Recipient: "https://signin.aws.amazon.com/saml"}},
			},
		},
		Conditions: &saml2.Conditions{
			NotBefore:    notBefore,
			NotOnOrAfter: notOnOrAfter,
			AudienceRestrictions: []saml2.AudienceRestriction{
				{Audiences: []saml2.Audience{{Value: "https://signin.aws.amazon.com/saml"}}},
			},
		},
		AttributeStatement: &saml2.AttributeStatement{Attributes: []saml2.Attribute{
			{
				FriendlyName: "Role",
				Name:         "https://aws.amazon.com/SAML/Attributes/Role",
				NameFormat:   "urn:oasis:names:tc:SAML:2.0:attrname-format:uri",
				Values:       []saml2.AttributeValue{{Value: fmt.Sprintf("%s,%s", roleArn, principalArn)}},
			},
		}},
		AuthnStatement: &saml2.AuthnStatement{AuthnInstant: now, SessionNotOnOrAfter: notOnOrAfter, AuthnContext: saml2.AuthnContext{AuthnContextClassRef: &saml2.AuthnContextClassRef{Value: saml2.AuthnContextPasswordProtectedTransport}}},
	}

	response := saml2.Response{
		ID:           saml2.NewID(),
		IssueInstant: now,
		Destination:  "https://signin.aws.amazon.com/saml",
		Issuer:       saml2.Issuer{Value: issuer},
		Status:       saml2.Status{StatusCode: saml2.StatusCode{Value: saml2.StatusSuccess}},
		Assertion:    &assertion,
	}

	// Sign the Response (AWS accepts signature on Response or Assertion)
	signer := dsig.NewDefaultSigningContext(dsig.TLSCertKeyPair{Cert: cert, PrivateKey: key})
	signer.Hash = dsig.SHA256
	signedXML, err := signer.SignEnveloped(response.Element())
	if err != nil {
		return "", fmt.Errorf("sign response: %w", err)
	}

	return base64.StdEncoding.EncodeToString([]byte(signedXML)), nil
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

func getAccessHandler(w http.ResponseWriter, r *http.Request) {
	issuer := mustGetEnv("SAML_ISSUER")
	roleArn := mustGetEnv("AWS_ROLE_ARN")
	principalArn := mustGetEnv("AWS_PRINCIPAL_ARN") // ARN of the SAML provider in AWS
	nameID := os.Getenv("SAML_NAMEID")
	if nameID == "" {
		nameID = "user@example.com"
	}
	keyPath := mustGetEnv("SAML_SIGNING_KEY_PATH")
	certPath := mustGetEnv("SAML_SIGNING_CERT_PATH")
	ttl := 2 * time.Minute
	if v := strings.TrimSpace(os.Getenv("SAML_TTL_SECONDS")); v != "" {
		if n, err := fmt.Sscanf(v, "%d", new(int)); n == 1 && err == nil {
			var secs int
			fmt.Sscanf(v, "%d", &secs)
			ttl = time.Duration(secs) * time.Second
		}
	}

	key, err := loadPrivateKey(keyPath)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	cert, err := loadCertificate(certPath)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	base64Resp, err := buildSignedSAMLResponse(roleArn, principalArn, issuer, nameID, ttl, key, cert)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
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
</body></html>`, base64Resp, relay)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write([]byte(html))
}

func main() {
	http.HandleFunc("/saml-login", samlLoginHandler)
	http.HandleFunc("/get-access", getAccessHandler)
	addr := ":8080"
	if v := strings.TrimSpace(os.Getenv("PORT")); v != "" {
		addr = ":" + v
	}
	log.Printf("listening on %s", addr)
	if err := http.ListenAndServe(addr, nil); err != nil {
		log.Fatal(err)
	}
}
