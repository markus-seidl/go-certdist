# go-certdist

`go-certdist` is a simple and secure tool for distributing SSL/TLS certificates from a central server to 
multiple clients. It uses `age` for end-to-end encryption, ensuring that certificates are only readable by the intended client.
Allowlisting age public keys is implemented to prevent unauthorized access to certificates.

One use case is for selfhosted/local setups, for example, a central server acquires a wildcard certificate for a domain and
distributes it to multiple local servers that are using that certificate.

## Features

- **Secure by Design**: Leverages `age` encryption for strong, modern, and easy-to-use public-key cryptography. Certificates are encrypted for each client. Clients require an `https://` server URL by default: age keeps the payload secret but does not prove who sent it, so over plain HTTP anyone on the network path could substitute certificates. Put the server behind a reverse proxy for https, or set `connection.allow_insecure_http: true` on the client for trusted networks only.
- **Efficient Distribution**: Clients only updates the certificate when the client's version is expired or missing.
- **Simple Configuration**: Uses straightforward YAML files for both server and client configuration.
- **Automated Renewals**: Automatically execute shell commands on the client after a new certificate is successfully downloaded.
- **Cross-Platform**: Builds and runs on Linux, macOS, and Windows.

## Links

| Repository                                                                   | Description               |
|------------------------------------------------------------------------------|---------------------------|
| [go-certdist](https://github.com/markus-seidl/go-certdist)                   | Root project              |
| [go-certdist-opnsense](https://github.com/markus-seidl/go-certdist-opnsense) | OPNSense Plugin           |
| [go-certdist-helm](https://github.com/markus-seidl/go-certdist-helm)         | Helm Chart                |
| [go-certdist-ansible](https://github.com/markus-seidl/go-certdist-ansible)   | Ansible Installation Role |
| [go-certdist-truenas](https://github.com/markus-seidl/go-certdist-truenas)   | TrueNAS App               |


## Getting Started

### Download release or docker container

You can download the latest release or use the docker container from GitHub Container Registry.

```bash
docker pull ghcr.io/markus-seidl/go-certdist:1.0
```

or 

```bash
curl -L https://github.com/markus-seidl/go-certdist/releases/latest/download/certdist-linux-amd64 -o certdist
```

### Build from Source

First, clone the repository and build the binary:

```bash
go build
```

This will create a `go-certdist` (or `go-certdist.exe`) binary in the project root.


### 2. Generate Keys

`go-certdist` uses `age` key pairs for encryption. The server needs the client's *public key* to encrypt the certificate, 
and the client uses its *private key* to decrypt it.
It's perfectly fine to also use `age-keygen` to generate these keys, if installed.

Generate a new key pair:

```bash
./go-certdist keygen
# AGE_PRIVATE_KEY=AGE-SECRET-KEY-1...
# AGE_PUBLIC_KEY=age1...
```

Save these keys. The `AGE_PRIVATE_KEY` is a secret and should be protected on the client machine. The `AGE_PUBLIC_KEY` is safe to share and has to be added to the server's configuration.

### 3. Create Configuration Files

You can generate dummy configuration files to get started quickly.

**Server Config:**

```bash
./go-certdist config server > server.yml
```

**Client Config:**

```bash
./go-certdist config client > client.yml
```

Now, edit these files with your specific settings.

## Usage

### Server

The server is responsible for serving certificates to authorized clients. Clients are identified by their age public keys.

**Example `server.yml`:**

```yaml
server:
  port: 8080  # Use a reverse proxy to serve https
  listen_address: "0.0.0.0"
  certificate_directories:
    - "/etc/letsencrypt/live"
public_age_keys:
  - "age1..." # Client 1's public key
  - "age1..." # Client 2's public key
```

- `port`: The port the server will listen on.
- `listen_address`: The IP address the server will listen on, defaults to `127.0.0.1`/localhost.
- `certificate_directories`: A list of directories where the server will look for certificates.
- `public_age_keys`: An allowlist of client age public keys that are authorized to request certificates.

**To start the server:**

```bash
./go-certdist server server.yml
```

### Client

The client requests certificates from the server for specific domains.

**Example `client.yml`:**

```yaml
interval_hours: 24
connection:
  server: "https://your-server.com"
  # allow_insecure_http: false  # set to true to permit http:// URLs (trusted networks only)
age_key:
  # public_key: <optional, auto-generated from private-key>
  private_key: "AGE-SECRET-KEY-1..."
certificate:
  - domain: "example.com"
    directory: "/path/to/client/certs/example.com"
    renew_commands:
      - "systemctl reload nginx"
      - "systemctl reload postfix"
```

- `server`: The URL of the `go-certdist` server.
- `private_key`: The client's secret `age` private key.
- `domain`: The domain for which to request a certificate.
- `directory`: The directory where the downloaded certificate files will be saved.
- `renew_commands`: A list of shell commands to execute after a new certificate is successfully downloaded.

**To run the client:**

```bash
./go-certdist client client.yml
```

The client will check for an existing certificate. If one exists and is not expiring soon, it will send its expiration date to the server. The server will only send a new certificate if the client's version is expired or missing. Otherwise, it returns a `304 Not Modified` and the client exits gracefully.

### Supplying the config via environment variable (Docker / TrueNAS)

Instead of mounting a config file, you can pass the whole config as a base64 encoded YAML document in `CERTDIST_CONFIG_YAML64` and leave out the path argument:

```bash
export CERTDIST_CONFIG_YAML64="$(base64 -w0 client.yml)"   # macOS: base64 -i client.yml
./go-certdist client
```

```bash
docker run -e CERTDIST_CONFIG_YAML64="$(base64 -w0 server.yml)" -p 8080:8080 <image> /certdist server
```

Line-wrapped base64 and missing `=` padding are accepted. Setting the variable *and* passing a path is an error, so it's always clear which config is used. The value may contain secrets (e.g. the client's age private key), so treat it like a secret.

## Development

To run the end-to-end integration test:

```bash
go build -o certdist
./scripts/run-integration-test.sh
```
