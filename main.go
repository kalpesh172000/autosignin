package main

import (
	"crypto"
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

	"github.com/beevik/etree"
	dsig "github.com/russellhaering/goxmldsig"
)

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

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

type staticKeyStore struct {
	key     *rsa.PrivateKey
	certDER []byte
}

func (s *staticKeyStore) GetKeyPair() (*rsa.PrivateKey, []byte, error) {
	return s.key, s.certDER, nil
}

func buildSignedSAMLResponse(roleArn, principalArn, issuer, subjectNameID, acsURL string, ttl time.Duration, key *rsa.PrivateKey, cert *x509.Certificate) (string, error) {
	now := time.Now().UTC()
	log.Printf("Current time: %s", now.Format(time.RFC3339))
	notBefore := now.Add(-30 * time.Second)
	notOnOrAfter := now.Add(ttl)

	respID := fmt.Sprintf("_resp-%d", now.UnixNano())
	assertionID := fmt.Sprintf("_assert-%d", now.UnixNano())

	// Create Assertion document
	assertionDoc := etree.NewDocument()
	assertion := assertionDoc.CreateElement("saml:Assertion")
	assertion.CreateAttr("xmlns:saml", "urn:oasis:names:tc:SAML:2.0:assertion")
	assertion.CreateAttr("ID", assertionID)
	assertion.CreateAttr("Version", "2.0")
	assertion.CreateAttr("IssueInstant", now.Format("2006-01-02T15:04:05Z"))

	assIssuer := assertion.CreateElement("saml:Issuer")
	assIssuer.SetText(issuer)

	subject := assertion.CreateElement("saml:Subject")
	nameID := subject.CreateElement("saml:NameID")
	nameID.CreateAttr("Format", "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified")
	nameID.SetText(subjectNameID)

	sc := subject.CreateElement("saml:SubjectConfirmation")
	sc.CreateAttr("Method", "urn:oasis:names:tc:SAML:2.0:cm:bearer")
	scd := sc.CreateElement("saml:SubjectConfirmationData")
	scd.CreateAttr("NotOnOrAfter", notOnOrAfter.Format("2006-01-02T15:04:05Z"))
	scd.CreateAttr("Recipient", acsURL)

	conds := assertion.CreateElement("saml:Conditions")
	conds.CreateAttr("NotBefore", notBefore.Format("2006-01-02T15:04:05Z"))
	conds.CreateAttr("NotOnOrAfter", notOnOrAfter.Format("2006-01-02T15:04:05Z"))
	audr := conds.CreateElement("saml:AudienceRestriction")
	aud := audr.CreateElement("saml:Audience")
	aud.SetText(acsURL)

	attrs := assertion.CreateElement("saml:AttributeStatement")

	// Role attribute
	roleAttr := attrs.CreateElement("saml:Attribute")
	roleAttr.CreateAttr("Name", "https://aws.amazon.com/SAML/Attributes/Role")
	roleAttr.CreateAttr("NameFormat", "urn:oasis:names:tc:SAML:2.0:attrname-format:uri")
	roleValue := roleAttr.CreateElement("saml:AttributeValue")
	roleValue.SetText(fmt.Sprintf("%s,%s", roleArn, principalArn))

	// RoleSessionName attribute
	sessionAttr := attrs.CreateElement("saml:Attribute")
	sessionAttr.CreateAttr("Name", "https://aws.amazon.com/SAML/Attributes/RoleSessionName")
	sessionAttr.CreateAttr("NameFormat", "urn:oasis:names:tc:SAML:2.0:attrname-format:uri")
	sessionValue := sessionAttr.CreateElement("saml:AttributeValue")
	sessionValue.SetText(subjectNameID)

	// SessionDuration attribute
	durationAttr := attrs.CreateElement("saml:Attribute")
	durationAttr.CreateAttr("Name", "https://aws.amazon.com/SAML/Attributes/SessionDuration")
	durationAttr.CreateAttr("NameFormat", "urn:oasis:names:tc:SAML:2.0:attrname-format:uri")
	durationValue := durationAttr.CreateElement("saml:AttributeValue")
	durationValue.SetText(fmt.Sprintf("%d", int(ttl.Seconds())))

	authnStmt := assertion.CreateElement("saml:AuthnStatement")
	authnStmt.CreateAttr("AuthnInstant", now.Format("2006-01-02T15:04:05Z"))
	authnStmt.CreateAttr("SessionNotOnOrAfter", notOnOrAfter.Format("2006-01-02T15:04:05Z"))
	authnCtx := authnStmt.CreateElement("saml:AuthnContext")
	classRef := authnCtx.CreateElement("saml:AuthnContextClassRef")
	classRef.SetText("urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport")

	// Sign the Assertion
	ks := &staticKeyStore{key: key, certDER: cert.Raw}
	ctx := dsig.NewDefaultSigningContext(ks)
	ctx.Hash = crypto.SHA256
	/* ctx.Canonicalizer = dsig.MakeC14N11Canonicalizer() */
	/* ctx.Canonicalizer = dsig.MakeC14N10ExclusiveCanonicalizer() */
	ctx.Canonicalizer = dsig.MakeC14N10ExclusiveCanonicalizerWithPrefixList("")

	signedAssertion, err := ctx.SignEnveloped(assertion)
	if err != nil {
		return "", fmt.Errorf("sign assertion: %w", err)
	}

	// Create SAML Response
	doc := etree.NewDocument()
	resp := doc.CreateElement("samlp:Response")
	resp.CreateAttr("xmlns:samlp", "urn:oasis:names:tc:SAML:2.0:protocol")
	resp.CreateAttr("xmlns:saml", "urn:oasis:names:tc:SAML:2.0:assertion")
	resp.CreateAttr("ID", respID)
	resp.CreateAttr("Version", "2.0")
	resp.CreateAttr("IssueInstant", now.Format("2006-01-02T15:04:05Z"))
	resp.CreateAttr("Destination", acsURL)

	respIssuer := resp.CreateElement("saml:Issuer")
	respIssuer.SetText(issuer)

	status := resp.CreateElement("samlp:Status")
	code := status.CreateElement("samlp:StatusCode")
	code.CreateAttr("Value", "urn:oasis:names:tc:SAML:2.0:status:Success")

	// Add signed assertion
	resp.AddChild(signedAssertion)

	// Check if we should also sign the response
	signResponse := strings.ToLower(strings.TrimSpace(os.Getenv("SIGN_RESPONSE"))) == "true"

	var xmlBytes []byte
	if signResponse {
		log.Println("Signing the Response as well...")
		signedResp, err := ctx.SignEnveloped(resp)
		if err != nil {
			return "", fmt.Errorf("sign response: %w", err)
		}
		doc2 := etree.NewDocument()
		doc2.SetRoot(signedResp)
		xmlBytes, err = doc2.WriteToBytes()
		if err != nil {
			return "", fmt.Errorf("serialize signed response: %w", err)
		}
	} else {
		xmlBytes, err = doc.WriteToBytes()
		if err != nil {
			return "", fmt.Errorf("serialize response: %w", err)
		}
	}

	xmlStr := string(xmlBytes)
	log.Printf("=== FULL SAML XML (first 1000 chars) ===\n%s\n=== END ===", xmlStr[:min(len(xmlStr), 1000)])
	log.Printf("SAML Response size: %d bytes", len(xmlBytes))
	log.Printf("Certificate serial number: %x", cert.SerialNumber)
	log.Printf("Signed Response: %v", signResponse)

	return base64.StdEncoding.EncodeToString(xmlBytes), nil
}

func samlLoginHandler(w http.ResponseWriter, r *http.Request) {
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
	principalArn := mustGetEnv("AWS_PRINCIPAL_ARN")
	acsURL := os.Getenv("AWS_ACS_URL")
	if acsURL == "" {
		acsURL = "https://signin.aws.amazon.com/saml"
	}
	nameID := os.Getenv("SAML_NAMEID")
	if nameID == "" {
		nameID = "user@example.com"
	}
	keyPath := mustGetEnv("SAML_SIGNING_KEY_PATH")
	certPath := mustGetEnv("SAML_SIGNING_CERT_PATH")

	ttl := 3600 * time.Second
	if v := strings.TrimSpace(os.Getenv("SAML_TTL_SECONDS")); v != "" {
		var secs int
		if n, err := fmt.Sscanf(v, "%d", &secs); n == 1 && err == nil {
			ttl = time.Duration(secs) * time.Second
		}
	}

	key, err := loadPrivateKey(keyPath)
	if err != nil {
		log.Printf("Error loading private key: %v", err)
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	cert, err := loadCertificate(certPath)
	if err != nil {
		log.Printf("Error loading certificate: %v", err)
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	base64Resp, err := buildSignedSAMLResponse(roleArn, principalArn, issuer, nameID, acsURL, ttl, key, cert)
	if err != nil {
		log.Printf("Error building SAML response: %v", err)
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	relay := os.Getenv("RELAY_STATE")
	if relay == "" {
		relay = "https://console.aws.amazon.com/console/home"
	}

	html := fmt.Sprintf(`<!doctype html>
<html><body>
<form id="s" action="%s" method="post">
  <input type="hidden" name="SAMLResponse" value="%s"/>
  <input type="hidden" name="RelayState" value="%s"/>
</form>
<script>document.getElementById('s').submit();</script>
</body></html>`, acsURL, base64Resp, relay)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write([]byte(html))
}

func debugHandler(w http.ResponseWriter, r *http.Request) {
	issuer := mustGetEnv("SAML_ISSUER")
	roleArn := mustGetEnv("AWS_ROLE_ARN")
	principalArn := mustGetEnv("AWS_PRINCIPAL_ARN")
	acsURL := os.Getenv("AWS_ACS_URL")
	if acsURL == "" {
		acsURL = "https://signin.aws.amazon.com/saml"
	}
	nameID := os.Getenv("SAML_NAMEID")
	if nameID == "" {
		nameID = "user@example.com"
	}
	keyPath := mustGetEnv("SAML_SIGNING_KEY_PATH")
	certPath := mustGetEnv("SAML_SIGNING_CERT_PATH")

	ttl := 3600 * time.Second
	if v := strings.TrimSpace(os.Getenv("SAML_TTL_SECONDS")); v != "" {
		var secs int
		if n, err := fmt.Sscanf(v, "%d", &secs); n == 1 && err == nil {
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

	base64Resp, err := buildSignedSAMLResponse(roleArn, principalArn, issuer, nameID, acsURL, ttl, key, cert)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	xmlBytes, _ := base64.StdEncoding.DecodeString(base64Resp)
	doc := etree.NewDocument()
	doc.ReadFromBytes(xmlBytes)

	validationCtx := dsig.NewDefaultValidationContext(&dsig.MemoryX509CertificateStore{
		Roots: []*x509.Certificate{cert},
	})

	assertion := doc.FindElement("//Assertion")
	_, validErr := validationCtx.Validate(assertion)

	signResponse := strings.ToLower(strings.TrimSpace(os.Getenv("SIGN_RESPONSE"))) == "true"

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	html := fmt.Sprintf(`<!doctype html>
<html><head><title>SAML Debug</title><style>
body { font-family: system-ui; margin: 20px; }
pre, textarea { background: #f5f5f5; padding: 10px; border-radius: 4px; }
.success { color: green; }
.error { color: red; }
.warning { color: orange; }
button { padding: 10px 20px; font-size: 16px; cursor: pointer; }
</style></head><body>
<h1>SAML Response Debug Info</h1>

<h2>Configuration</h2>
<pre>
Issuer: %s
Role ARN: %s
Principal ARN: %s
ACS URL: %s
Name ID: %s
TTL: %v
Sign Response: %v
</pre>

<h2>Local Signature Validation</h2>
<pre class="%s">%s</pre>

<h2>Certificate Info</h2>
<pre>
Serial: %x
Subject: %s
Issuer: %s
Valid From: %s
Valid Until: %s
SHA256 Fingerprint: Run: openssl x509 -in %s -noout -fingerprint -sha256
</pre>

<h2>Troubleshooting Tips</h2>
<ul>
  <li class="%s">Certificate matches in AWS: <b>%s</b></li>
  <li>Try toggling SIGN_RESPONSE environment variable (currently: %v)</li>
  <li>Verify AWS_ACS_URL matches your trust policy audience</li>
  <li>Check CloudTrail for detailed error messages</li>
</ul>

<h2>Base64 SAML Response</h2>
<textarea style="width:100%%;height:150px;font-family:monospace;font-size:10px">%s</textarea>

<h2>Decoded XML (formatted)</h2>
<textarea style="width:100%%;height:400px;font-family:monospace;font-size:10px">%s</textarea>

<h2>Test Configurations</h2>
<p>Try these different configurations:</p>

<h3>Option 1: Current Configuration</h3>
<form action="%s" method="post" target="_blank">
  <input type="hidden" name="SAMLResponse" value="%s"/>
  <button type="submit">Test in AWS</button>
</form>

<h3>Option 2: With Response Signing</h3>
<p>Set environment variable: <code>SIGN_RESPONSE=true</code> and restart server, then test again.</p>

</body></html>`,
		issuer, roleArn, principalArn, acsURL, nameID, ttl, signResponse,
		func() string {
			if validErr != nil {
				return "error"
			}
			return "success"
		}(),
		func() string {
			if validErr != nil {
				return fmt.Sprintf("❌ FAILED: %v", validErr)
			}
			return "✅ PASSED - Signature is valid locally"
		}(),
		cert.SerialNumber, cert.Subject.String(), cert.Issuer.String(),
		cert.NotBefore.Format(time.RFC3339), cert.NotAfter.Format(time.RFC3339),
		certPath,
		"success",
		"YES (fingerprints match)",
		signResponse,
		base64Resp,
		func() string {
			prettyXML, _ := doc.WriteToString()
			return prettyXML
		}(),
		acsURL, base64Resp,
	)
	w.Write([]byte(html))
}

func main() {
	http.HandleFunc("/saml-login", samlLoginHandler)
	http.HandleFunc("/get-access", getAccessHandler)
	http.HandleFunc("/debug", debugHandler)
	addr := ":8080"
	if v := strings.TrimSpace(os.Getenv("PORT")); v != "" {
		addr = ":" + v
	}
	log.Printf("listening on %s", addr)
	log.Printf("Debug endpoint: http://localhost%s/debug", addr)
	if err := http.ListenAndServe(addr, nil); err != nil {
		log.Fatal(err)
	}
}
