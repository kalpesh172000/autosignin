# autosignin (minimal SAML auto-post to AWS)

A tiny Go server that can either:

- Use your already-signed base64 SAML (`/saml-login`), or
- Generate and sign a SAML Response itself and post to AWS (`/get-access`).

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
- Generate & sign: http://localhost:8080/get-access

The server returns an HTML page that auto-submits the SAMLResponse and RelayState to AWS.

## Environment variables

- PORT: server port (default 8080)
- RELAY_STATE: destination URL after AWS signs in (default AWS console home)
- BASE64_SAML_ASSERTION: optional default assertion if not provided by query param

## AWS setup (one-time)

1) Create a SAML provider in IAM and upload your IdP public certificate (X.509). Note the provider ARN (principal ARN).

2) Create an IAM role trusted by that SAML provider. Trust policy (example):

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": { "Federated": "arn:aws:iam::<ACCOUNT_ID>:saml-provider/<PROVIDER_NAME>" },
      "Action": "sts:AssumeRoleWithSAML",
      "Condition": {
        "StringEquals": { "SAML:aud": "https://signin.aws.amazon.com/saml" }
      }
    }
  ]
}
```

3) Attach a policy that grants access to your S3 bucket, e.g. replace `<ACCOUNT_ID>` and `<BUCKET_NAME>`:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "s3:ListBucket"
      ],
      "Resource": [
        "arn:aws:s3:::<BUCKET_NAME>"
      ]
    },
    {
      "Effect": "Allow",
      "Action": [
        "s3:GetObject",
        "s3:PutObject",
        "s3:DeleteObject"
      ],
      "Resource": [
        "arn:aws:s3:::<BUCKET_NAME>/*"
      ]
    }
  ]
}
```

4) Set environment variables for generator pathway (`/get-access`):

- `SAML_ISSUER` (e.g. `urn:autosignin`)
- `AWS_ROLE_ARN` (the role you created)
- `AWS_PRINCIPAL_ARN` (the SAML provider ARN)
- `SAML_SIGNING_KEY_PATH` (PEM private key)
- `SAML_SIGNING_CERT_PATH` (PEM cert corresponding to the uploaded public key)
- `SAML_TTL_SECONDS` (optional, default ~120 seconds)

Open: http://localhost:8080/get-access

## Notes

- This server does not build or sign SAML. It expects a valid, base64-encoded SAML assertion that AWS will accept.
- For production, ensure you generate a short-lived, single-use, signed assertion from your IdP and deliver it to the browser securely.
