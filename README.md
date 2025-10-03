# autosignin (minimal SAML auto-post to AWS)

A tiny Go server that returns an auto-post HTML form to https://signin.aws.amazon.com/saml. You supply a base64-encoded SAML assertion (already signed by your IdP) via query param or environment variable. The browser posts to AWS and the user lands in the AWS Console already logged in.

## Run

```bash
cd /home/kalpesh/projects/autosignin
# optional: set defaults
export PORT=8080
export RELAY_STATE="https://console.aws.amazon.com/console/home"
# option A: set assertion via env var
export BASE64_SAML_ASSERTION="<BASE64_ENCODED_SAML_ASSERTION>"
# start server
go run .
```

Then open:

- With env var assertion: http://localhost:8080/saml-login
- With query param assertion: http://localhost:8080/saml-login?saml=<BASE64_ENCODED_SAML_ASSERTION>

The server returns an HTML page that auto-submits the SAMLResponse and RelayState to AWS.

## Environment variables

- PORT: server port (default 8080)
- RELAY_STATE: destination URL after AWS signs in (default AWS console home)
- BASE64_SAML_ASSERTION: optional default assertion if not provided by query param

## Notes

- This server does not build or sign SAML. It expects a valid, base64-encoded SAML assertion that AWS will accept.
- For production, ensure you generate a short-lived, single-use, signed assertion from your IdP and deliver it to the browser securely.
