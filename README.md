# AWS SAML Auto-Login Portal

A minimal Go server that generates signed SAML assertions and auto-posts them to AWS, allowing users to seamlessly log into the AWS Console without seeing any tokens in the URL. After the TTL expires, users are automatically logged out.

## Table of Contents

1. [Overview](#overview)
2. [Prerequisites](#prerequisites)
3. [Step-by-Step Setup](#step-by-step-setup)
4. [Running the Application](#running-the-application)
5. [Testing](#testing)
6. [Troubleshooting](#troubleshooting)
7. [Security Considerations](#security-considerations)

## Overview

This application implements a SAML Identity Provider (IdP) that:
- Generates signed SAML assertions with AWS Role attributes
- Posts them directly to AWS SAML endpoint via auto-submit HTML forms
- Provides seamless console access with configurable session duration
- Automatically logs users out when TTL expires

**End User Experience:**
1. User visits `/get-access` endpoint
2. Server generates signed SAML assertion
3. Browser auto-posts to AWS SAML endpoint
4. User lands in AWS Console already logged in
5. Session expires automatically after configured TTL

## Prerequisites

- AWS Account with admin access
- Go 1.22+ installed
- OpenSSL installed
- Basic understanding of AWS IAM and SAML

## Step-by-Step Setup

### Step 1: Generate Signing Key and Certificate

Create a self-signed certificate for SAML signing:

```bash
# Generate RSA private key (2048-bit)
openssl genrsa -out saml.key 2048

# Generate self-signed certificate (valid for 1 year)
openssl req -x509 -new -nodes -key saml.key -sha256 -days 365 \
  -subj "/CN=autosignin/O=autosignin" -out saml.crt

# Verify the certificate
openssl x509 -in saml.crt -text -noout

# Get the SHA-256 fingerprint (you'll need this)
openssl x509 -in saml.crt -noout -fingerprint -sha256
```

**Important:** Save the SHA-256 fingerprint output - you'll need it to verify the certificate matches in AWS.

### Step 2: Create SAML Provider in AWS

#### 2.1 Create Metadata XML

Extract the certificate body (base64, no headers/footers):

```bash
# Extract certificate body
CERT_BODY=$(awk 'BEGIN{p=0} /BEGIN CERT/{p=1;next} /END CERT/{p=0} p' saml.crt | tr -d '\n')

# Create SAML metadata XML
cat > metadata.xml <<EOF
<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata"
                  xmlns:ds="http://www.w3.org/2000/09/xmldsig#"
                  entityID="urn:autosignin">
  <IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <KeyDescriptor use="signing">
      <ds:KeyInfo>
        <ds:X509Data>
          <ds:X509Certificate>${CERT_BODY}</ds:X509Certificate>
        </ds:X509Data>
      </ds:KeyInfo>
    </KeyDescriptor>
    <SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"
                         Location="https://example.com/sso"/>
  </IDPSSODescriptor>
</EntityDescriptor>
EOF
```

#### 2.2 Upload to AWS IAM

1. Go to **AWS IAM Console** → **Identity providers** → **Add provider**
2. Select **SAML**
3. Provider name: `autosignin` (or any name you prefer)
4. **Upload metadata document**: Select the `metadata.xml` file you just created
5. Click **Add provider**
6. **Note the Provider ARN** (looks like `arn:aws:iam::123456789012:saml-provider/autosignin`)

### Step 3: Create IAM Role

#### 3.1 Create the Role

1. Go to **IAM Console** → **Roles** → **Create role**
2. Select **SAML 2.0 federation**
3. Choose your SAML provider (`autosignin`)
4. Check **Require SAML**
5. Click **Next**

#### 3.2 Set Session Duration

1. In **Additional settings**:
   - Set **Maximum session duration** to `5 minutes` (300 seconds)
2. Click **Next**

#### 3.3 Attach Trust Policy

Replace the default trust policy with this (update the ARN):

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": {
        "Federated": "arn:aws:iam::YOUR_ACCOUNT_ID:saml-provider/autosignin"
      },
      "Action": "sts:AssumeRoleWithSAML",
      "Condition": {
        "StringEquals": {
          "SAML:aud": "https://signin.aws.amazon.com/saml"
        }
      }
    }
  ]
}
```

#### 3.4 Attach Permissions Policy

Create a custom policy for S3 bucket access (replace `kalpeshbucket123` with your bucket name):

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "ListBucket",
      "Effect": "Allow",
      "Action": [
        "s3:ListBucket"
      ],
      "Resource": [
        "arn:aws:s3:::kalpeshbucket123"
      ]
    },
    {
      "Sid": "ObjectAccess",
      "Effect": "Allow",
      "Action": [
        "s3:GetObject",
        "s3:PutObject",
        "s3:DeleteObject"
      ],
      "Resource": [
        "arn:aws:s3:::kalpeshbucket123/*"
      ]
    }
  ]
}
```

#### 3.5 Complete Role Creation

1. Role name: `s3bucketuser` (or any name)
2. Description: `SAML role for S3 bucket access`
3. Click **Create role**
4. **Note the Role ARN** (looks like `arn:aws:iam::123456789012:role/s3bucketuser`)

### Step 4: Configure Environment Variables

Create a `.env` file or set environment variables:

```bash
# Required - SAML Configuration
export SAML_ISSUER="urn:autosignin"  # Must match metadata.xml entityID
export AWS_ROLE_ARN="arn:aws:iam::YOUR_ACCOUNT_ID:role/s3bucketuser"
export AWS_PRINCIPAL_ARN="arn:aws:iam::YOUR_ACCOUNT_ID:saml-provider/autosignin"

# Required - Certificate Paths
export SAML_SIGNING_KEY_PATH="/absolute/path/to/saml.key"
export SAML_SIGNING_CERT_PATH="/absolute/path/to/saml.crt"

# Optional - Session Configuration
export SAML_NAMEID="s3bucketuser"  # User identifier
export SAML_TTL_SECONDS="300"      # 5 minutes
export AWS_ACS_URL="https://signin.aws.amazon.com/saml"  # AWS SAML endpoint
export RELAY_STATE="https://console.aws.amazon.com/console/home"  # Destination after login
export PORT="8080"

# Optional - Debugging
export SIGN_RESPONSE="false"  # Set to "true" to also sign the Response element
```

**Important:** Replace `YOUR_ACCOUNT_ID` with your actual AWS account ID.

### Step 5: Update Makefile

Update your `Makefile` with the correct values:

```makefile
start:
	@AWS_PRINCIPAL_ARN="arn:aws:iam::YOUR_ACCOUNT_ID:saml-provider/autosignin" \
	AWS_ROLE_ARN="arn:aws:iam::YOUR_ACCOUNT_ID:role/s3bucketuser" \
	SAML_ISSUER="urn:autosignin" \
	SAML_SIGNING_KEY_PATH="/absolute/path/to/saml.key" \
	SAML_SIGNING_CERT_PATH="/absolute/path/to/saml.crt" \
	SAML_NAMEID="s3bucketuser" \
	SAML_TTL_SECONDS=300 \
	RELAY_STATE="https://console.aws.amazon.com/console/home" \
	PORT="8080" \
	go run .
```

## Running the Application

### Method 1: Using Makefile

```bash
make start
```

### Method 2: Direct Go Run

```bash
# Set all environment variables first
export SAML_ISSUER="urn:autosignin"
export AWS_ROLE_ARN="arn:aws:iam::123456789012:role/s3bucketuser"
export AWS_PRINCIPAL_ARN="arn:aws:iam::123456789012:saml-provider/autosignin"
export SAML_SIGNING_KEY_PATH="/home/kalpesh/projects/autosignin/saml.key"
export SAML_SIGNING_CERT_PATH="/home/kalpesh/projects/autosignin/saml.crt"
export SAML_NAMEID="s3bucketuser"
export SAML_TTL_SECONDS=300

# Run the application
go run .
```

### Method 3: Build and Run

```bash
# Build the binary
go build -o autosignin .

# Run with environment variables
./autosignin
```

## Testing

### 1. Basic Functionality Test

1. Start the server: `make start`
2. Open browser to: `http://localhost:8080/get-access`
3. You should be automatically redirected to AWS Console
4. Verify you're logged in and can access S3 bucket `kalpeshbucket123`

### 2. Debug Page Test

1. Open: `http://localhost:8080/debug`
2. Check all sections:
   - **Configuration**: Verify all values are correct
   - **Local Signature Validation**: Should show "✅ PASSED"
   - **Certificate Info**: Verify dates and fingerprint
   - **Troubleshooting Tips**: All should show green checkmarks

### 3. Session Duration Test

1. Set `SAML_TTL_SECONDS=60` (1 minute)
2. Restart server and test `/get-access`
3. Wait 1 minute and try to perform an action in AWS Console
4. You should be logged out automatically

### 4. Certificate Verification Test

```bash
# Get local certificate fingerprint
openssl x509 -in saml.crt -noout -fingerprint -sha256

# Compare with AWS IAM Console:
# IAM → Identity providers → autosignin → View certificate
# The SHA-256 fingerprints must match exactly
```

## Troubleshooting

### Common Issues and Solutions

#### 1. "Response signature invalid"

**Causes:**
- Certificate mismatch between local and AWS
- Incorrect signing algorithm
- Malformed SAML XML

**Solutions:**
1. Verify certificate fingerprints match:
   ```bash
   openssl x509 -in saml.crt -noout -fingerprint -sha256
   ```
2. Check `/debug` page for local signature validation
3. Ensure `SAML_ISSUER` matches the entityID in metadata.xml
4. Try setting `SIGN_RESPONSE=true` and restart

#### 2. "RoleSessionName is required"

**Cause:** Missing RoleSessionName attribute in SAML assertion

**Solution:** Ensure `SAML_NAMEID` environment variable is set

#### 3. "Your request did not include a SAML response"

**Causes:**
- Malformed SAML XML
- Incorrect base64 encoding
- Missing required elements

**Solutions:**
1. Check server logs for SAML XML output
2. Verify all required SAML elements are present
3. Test with `/debug` endpoint

#### 4. "Response must contain an assertion with a mandatory signature"

**Cause:** SAML assertion is not signed

**Solution:** Ensure signing is working - check `/debug` page

#### 5. Certificate Issues

**Symptoms:**
- Signature validation fails
- AWS rejects the assertion

**Solutions:**
1. Regenerate certificate:
   ```bash
   openssl genrsa -out saml.key 2048
   openssl req -x509 -new -nodes -key saml.key -sha256 -days 365 \
     -subj "/CN=autosignin/O=autosignin" -out saml.crt
   ```
2. Update metadata.xml with new certificate
3. Recreate SAML provider in AWS IAM
4. Update `SAML_SIGNING_CERT_PATH` environment variable

### Debugging Steps

1. **Check server logs** for detailed error messages
2. **Use `/debug` endpoint** to validate configuration
3. **Verify AWS CloudTrail** for detailed SAML errors
4. **Test with different TTL values** (start with 3600 seconds)
5. **Try both assertion and response signing** (`SIGN_RESPONSE=true`)

### Log Analysis

The server logs important information:

```
2025/10/04 19:02:00 Current time: 2025-10-04T13:32:00Z
2025/10/04 19:02:00 === FULL SAML XML (first 1000 chars) ===
<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"...
2025/10/04 19:02:00 SAML Response size: 4178 bytes
2025/10/04 19:02:00 Certificate serial number: 1234567890abcdef
2025/10/04 19:02:00 Signed Response: false
```

**What to look for:**
- SAML XML structure looks correct
- Response size is reasonable (3000-5000 bytes)
- Certificate serial number is present
- No error messages during signing

## Security Considerations

### Production Deployment

1. **Use HTTPS**: Always run behind HTTPS in production
2. **Secure Key Storage**: Store private keys in AWS KMS or HSM
3. **Short TTL**: Use minimal session duration (5-15 minutes)
4. **Access Control**: Restrict access to `/get-access` endpoint
5. **Audit Logging**: Log all access attempts and failures
6. **Key Rotation**: Regularly rotate signing certificates

### Environment Variables Security

```bash
# Use absolute paths for key/cert files
export SAML_SIGNING_KEY_PATH="/secure/path/saml.key"
export SAML_SIGNING_CERT_PATH="/secure/path/saml.crt"

# Set restrictive file permissions
chmod 600 saml.key
chmod 644 saml.crt
```

### AWS IAM Best Practices

1. **Least Privilege**: Grant minimal required permissions
2. **Conditional Access**: Use additional conditions in trust policy
3. **Regular Audits**: Review and rotate roles regularly
4. **CloudTrail**: Enable CloudTrail for all SAML activities

## API Endpoints

- `GET /get-access` - Generate SAML assertion and auto-post to AWS
- `GET /saml-login?saml=BASE64` - Use pre-generated SAML assertion
- `GET /debug` - Debug page with configuration validation

## Environment Variables Reference

| Variable | Required | Default | Description |
|----------|----------|---------|-------------|
| `SAML_ISSUER` | Yes | - | SAML issuer identifier (must match AWS provider entityID) |
| `AWS_ROLE_ARN` | Yes | - | ARN of the IAM role to assume |
| `AWS_PRINCIPAL_ARN` | Yes | - | ARN of the SAML provider in AWS |
| `SAML_SIGNING_KEY_PATH` | Yes | - | Path to RSA private key file |
| `SAML_SIGNING_CERT_PATH` | Yes | - | Path to X.509 certificate file |
| `SAML_NAMEID` | No | `user@example.com` | User identifier in SAML assertion |
| `SAML_TTL_SECONDS` | No | `3600` | Assertion validity duration in seconds |
| `AWS_ACS_URL` | No | `https://signin.aws.amazon.com/saml` | AWS SAML endpoint |
| `RELAY_STATE` | No | AWS console home | Destination URL after login |
| `PORT` | No | `8080` | Server port |
| `SIGN_RESPONSE` | No | `false` | Also sign the Response element |

## Support

If you encounter issues:

1. Check the `/debug` endpoint for configuration validation
2. Review server logs for detailed error messages
3. Verify certificate fingerprints match between local and AWS
4. Test with different TTL values and signing options
5. Check AWS CloudTrail for detailed SAML errors

For additional help, ensure all environment variables are set correctly and the certificate matches exactly what's uploaded to AWS IAM.