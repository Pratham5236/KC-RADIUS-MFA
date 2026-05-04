# Keycloak RADIUS OTP Authenticator

A minimal Keycloak authentication SPI provider for OTP-only RADIUS validation (FortiAuthenticator style).

## What it does

- Runs as a custom execution in Browser Authentication Flow.
- Prompts user for OTP only.
- Sends a single RADIUS Access-Request:
  - `User-Name` = Keycloak username (or mapped user attribute)
  - `User-Password` = OTP entered by user
- Login succeeds only when RADIUS returns Access-Accept.
- Uses `tinyradius-netty` for RADIUS packet encode/decode and response verification.

## Build

```bash
mvn clean package
```

Output JAR:

`target/keycloak-radius-otp-authenticator-1.0.0.jar`

Runtime dependency JARs are copied to:

`target/dependency/`

## Deploy

1. Copy provider JAR and all runtime dependencies to Keycloak providers directory:
   - `target/keycloak-radius-otp-authenticator-1.0.0.jar`
   - `target/dependency/*.jar`
   - Quarkus distro target directory: `providers/`
2. Rebuild/start Keycloak:

```bash
bin/kc.sh build
bin/kc.sh start
```

## Local Docker Test Setup

This repository now includes a minimal FreeRADIUS container for local testing via
`docker-compose.yml`.

### What it gives you

- `radius` service on UDP `1812`
- test RADIUS shared secret: `testing123`
- test user: `alice`
- test OTP: `123456`

The RADIUS server uses a flat-file user entry in:

`docker/radius/raddb/mods-config/files/authorize`

The Keycloak container can reach it on hostname:

`radius`

### Start the stack

```bash
mkdir -p providers themes
cp target/keycloak-radius-otp-authenticator-1.0.0.jar providers/
cp target/dependency/*.jar providers/
docker compose up --build
```

### Configure the authenticator in Keycloak

Use the Browser flow setup described below, then configure the execution with:

- `RADIUS Host`: `radius`
- `RADIUS Port`: `1812`
- `RADIUS Shared Secret`: `testing123`
- `Timeout (ms)`: `3000`
- `Retries`: `1`
- `Username Attribute`: leave blank unless you want a mapped attribute
- `NAS Identifier`: `keycloak`

### Test login

1. Create a Keycloak user named `alice`.
2. Set a normal Keycloak password for the first login step.
3. Log in through the browser flow containing this authenticator.
4. When prompted for OTP, enter `123456`.

If the username sent to RADIUS is `alice` and the OTP is `123456`, FreeRADIUS will
return `Access-Accept`.

## Flow setup

1. `Authentication` -> `Flows`.
2. Copy the `browser` flow.
3. In the copied flow, keep `Username Password Form` as-is.
4. Add execution: `RADIUS OTP (Forti OTP-only)` after password form.
5. Set execution requirement to `REQUIRED`.
6. Configure the execution with RADIUS values.
7. Bind the copied flow as Browser flow in `Bindings`.

## Authenticator config fields

- `RADIUS Host`: FortiAuthenticator host/IP.
- `RADIUS Port`: default `1812`.
- `RADIUS Shared Secret`: RADIUS client shared secret.
- `Timeout (ms)`: socket timeout per attempt.
- `Retries`: retry count after timeout.
- `Username Attribute`: optional Keycloak user attribute to send as `User-Name`.
- `NAS Identifier`: optional `NAS-Identifier` value.

## FortiAuthenticator requirement

The target RADIUS policy must be OTP-only (token verification only). This provider does not do challenge-response or push.
