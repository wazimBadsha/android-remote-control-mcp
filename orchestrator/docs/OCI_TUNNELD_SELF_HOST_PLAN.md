# OCI Always Free Self-Hosted `android-remote-control-mcp-tunneld` Plan

Verified zero-secret deployment & client-fork spec grounded in `wazimBadsha/android-remote-control-mcp-tunneld` (`README.md`, `deploy/docker-compose.yml`, `deploy/tunneld.env.example`, `.goreleaser.yaml`) and `android-remote-control-mcp` (`ArcTunnelHosts.kt`, `ArcTunnelEnv.kt`, `app/build.gradle.kts`).

## 1. Multi-Arch Image & OCI Always Free Target

- **Prebuilt multi-arch image**: **YES** (`linux/amd64` + **`linux/arm64`**, distroless `gcr.io/distroless/static:nonroot`, `ENTRYPOINT ["/tunneld", "serve"]`).
  - Registry: `ghcr.io/danielealbano/android-remote-control-mcp-tunneld:<version>` (**no leading `v`**; e.g., git tag `v0.6.0` → `:0.6.0`, or `:latest`).
- **OCI Always Free shape**: `ap-mumbai-1` or `ap-hyderabad-1` — Ampere A1.Flex (`1 OCPU`, `6 GB RAM`, `linux/arm64` native) or AMD `VM.Standard.E2.1.Micro` (`linux/amd64` fallback).
- **Storage**: Replace local MinIO (`pgsty/silo`) with **OCI Object Storage S3-compatible API** (`https://<namespace>.compat.objectstorage.<region>.oraclecloud.com`).
  - Run upstream's **read-after-write probe** before go-live (`PUT → GET → overwrite-PUT → GET` returns newest body; missing key returns `404 NoSuchKey`).
  - Set bucket lifecycle retention rules once: `tunnel-logs/` (90 days), `rejected-enroll/` (30 days), `phones-seen/` (63 days).
  - Least-privilege credential scope: object read/write/delete + bucket list.
- **Transient state**: `valkey/valkey:9.2-alpine` with `["valkey-server", "--save", "", "--appendonly", "no"]` on compose-internal network only.

## 2. Android Client Changes (Preserve Official `v1.14.0` APK)

| Item | Repo Evidence | Requirement |
| --- | --- | --- |
| Coexisting package ID | `app/build.gradle.kts:500-504` | Install `gmsDebug` (`com.danielealbano.androidremotecontrolmcp.gms.debug`) or a separate suffix — never overwrite official release `com.danielealbano.androidremotecontrolmcp`. |
| Host derivation | `ArcTunnelHosts.kt:9-11` | Single setting `arcTunnelBaseAddress` (default `arc-tunnel.io`). Derives **`enroll.<base>`**, **`connect.<base>`** (**NOT** `control.<base>`), and **`d.<base>`** (`*.d.<base>`). |
| Per-env isolation | `ArcTunnelHosts.kt:14-20` | `envKey = "e" + sha256(enroll\nconnect\nd)[:6 bytes hex]` auto-isolates keystore aliases and JSON metadata. |
| ADB / debug overrides | `AdbConfigReceiver.kt:64`, `ArcTunnelEnv.kt:16-24` | `--es arc_tunnel_base_address "<domain>"` works in both builds. `arcTunnelEdgeOverride` & `arcTunnelTrustedCaPem` are `BuildConfig.DEBUG`-only. |
| Status page check | `ArcTunnelProvider.kt:136-138` | Auto-disabled when `arcTunnelBaseAddress != "arc-tunnel.io"`. |
| Signer allowlist | `deploy/tunneld.env.example:16` | Add accepted APK signing-cert SHA-256 hex digest (one per line) to `./attest/signers.txt` (`TUNNELD_ATTEST_SIGNER_DIGEST_FILE=/attest/signers.txt`, hot-reloaded). |

## 3. Verified `TUNNELD_*` Env Var Mapping

| Env Var | Source | OCI Value / Notes |
| --- | --- | --- |
| `TUNNELD_REDIS_URL` | compose `environment:` | `redis://valkey:6379` |
| `TUNNELD_TUNNEL_DOMAIN` | compose `environment:` | `d.<YOUR_DOMAIN>` (public SNI `<name>.d.<YOUR_DOMAIN>`) |
| `TUNNELD_ENROLL_HOST` | compose `environment:` | `enroll.<YOUR_DOMAIN>` |
| `TUNNELD_CONTROL_HOST` | compose `environment:` | **`connect.<YOUR_DOMAIN>`** (note env key is `_CONTROL_HOST`, DNS host is `connect.`) |
| `TUNNELD_PUBLIC_IP` | compose `environment:` | `<OCI_PUBLIC_IP>` |
| `TUNNELD_MESH_ADVERTISE` | compose `environment:` | `tunneld:9443` (single-replica self-address; never publish `:9443`) |
| `TUNNELD_S3_ENDPOINT` | compose `environment:` | `https://<OCI_NAMESPACE>.compat.objectstorage.<OCI_REGION>.oraclecloud.com` |
| `TUNNELD_S3_BUCKET` | compose `environment:` | `<YOUR_TUNNELD_BUCKET>` |
| `TUNNELD_S3_ACCESS_KEY` | compose `environment:` | `<OCI_CUSTOMER_SECRET_ACCESS_KEY>` |
| `TUNNELD_S3_SECRET_KEY` | compose `environment:` | `<OCI_CUSTOMER_SECRET_KEY>` |
| `TUNNELD_S3_REGION` | `tunneld.env` | `<OCI_REGION>` (e.g., `ap-mumbai-1`) |
| `TUNNELD_S3_FORCE_PATH_STYLE` | `tunneld.env` | `true` |
| `TUNNELD_CA_CERT` / `TUNNELD_CA_KEY` | `tunneld.env` | `/ca/ca.pem`, `/ca/ca-key.pem` (generate once via upstream `deploy/scripts/gen-ca.sh`) |
| `TUNNELD_CONN_LOG_DIR` | `tunneld.env` | `/conn-logs` |
| `TUNNELD_ATTEST_SIGNER_DIGEST_FILE` | `tunneld.env` | `/attest/signers.txt` (hot-reloadable SHA-256 hex digests, one per line) |
| `TUNNELD_ACME_EMAIL` | `tunneld.env` | `<OPS_EMAIL>` |
| `TUNNELD_ACME_ACCOUNT_DIR` | `tunneld.env` | `/acme` |
| `TUNNELD_ACME_CHALLENGE_LE` | `tunneld.env` | `tls-alpn-01` (answered on `:443`) |
| `TUNNELD_ACME_CHALLENGE_GTS` | `tunneld.env` | `tls-alpn-01` (optional; requires `TUNNELD_ACME_GTS_ACCOUNT`) |
| `TUNNELD_ACME_CHALLENGE_ZEROSSL` | `tunneld.env` | `http-01` (answered on `:80`; active only if both `TUNNELD_ACME_EAB_ZEROSSL_*` set) |
| `TUNNELD_ACME_DNS_PROVIDER` | `tunneld.env` | Optional (empty unless a CA is set to `dns-01`; e.g., `cloudflare` + `CF_DNS_API_TOKEN`) |
| `TUNNELD_BAN_FILE` | `tunneld.env` | `/banfiles-manual/bans.txt` (optional comma-separated list with `/banfiles/droplist.bans` if fetcher added) |
| `TUNNELD_DBIP_COUNTRY_LITE_CSV` | `tunneld.env` | Optional (omit/empty if geo fetcher not run on Always Free) |
| `TUNNELD_LOG` | `tunneld.env` | `output=std;level=info,output=/logs/tunneld.log;level=info;maxsize=50m;maxfiles=20` |

## 4. Networking, Dual Firewall & DNS

- **Ports**: Publish **only** `443:443` (raw edge TLS splice + mTLS control + ACME `tls-alpn-01`) and `80:80` (ACME `http-01`). **Never** publish `:9443` (mesh) or `:9090` (metrics) or `:6379` (Valkey). Restrict `22/tcp` SSH to admin IP.
- **Dual firewall**:
  1. OCI VCN Security List / NSG: ingress TCP `443`, `80` (`0.0.0.0/0`), `22` (`<ADMIN_IP>/32`).
  2. Host firewall (`ufw` on Ubuntu / `firewall-cmd` on Oracle Linux): explicitly open `443/tcp` + `80/tcp` (remove default OCI `REJECT` before saving).
- **DNS (`A` records, proxy/orange-cloud OFF)**:
  - `enroll.<YOUR_DOMAIN>` → `<OCI_PUBLIC_IP>`
  - `connect.<YOUR_DOMAIN>` → `<OCI_PUBLIC_IP>`
  - `*.d.<YOUR_DOMAIN>` → `<OCI_PUBLIC_IP>`
- **CAA records**: Publish `issue` records for Let's Encrypt (`tls-alpn-01`), GTS (`tls-alpn-01`), and ZeroSSL (`http-01`) if CAA is configured.

## 5. Deployment Kit Files

- [orchestrator/deploy/docker-compose.oci.yml](../deploy/docker-compose.oci.yml): `tunneld` (`ghcr.io` multi-arch `linux/amd64`+`linux/arm64`) + `valkey:9.2-alpine`, OCI Object Storage S3 endpoint (no MinIO).
- [orchestrator/deploy/.env.oci.example](../deploy/.env.oci.example): Compose interpolation vars (`DEPLOY_UID`, domains, `PUBLIC_IP`, `S3_*`). Copy to `.env` (gitignored).
- [orchestrator/deploy/tunneld.env.example](../deploy/tunneld.env.example): `tunneld` process-only `TUNNELD_*` vars (least privilege — never pass `.env` as `env_file` to `tunneld`). Copy to `tunneld.env` (gitignored).

## 6. First-Boot Checklist (On OCI VM)

1. Generate internal CA once using upstream `deploy/scripts/gen-ca.sh ./ca`.
2. `mkdir -p ./logs ./acme ./conn-logs ./banfiles ./attest && : > ./banfiles/bans.txt && : > ./attest/signers.txt`.
3. Paste `gms.debug` (or fork release) signing-cert SHA-256 hex digest (one per line) into `./attest/signers.txt`.
4. Copy `.env.oci.example` → `.env` and `tunneld.env.example` → `tunneld.env`; fill placeholders.
5. Run S3 read-after-write probe against OCI Object Storage bucket; configure lifecycle rules (`90d`/`30d`/`63d`).
6. `docker compose -f docker-compose.oci.yml config -q && docker compose -f docker-compose.oci.yml up -d`.
