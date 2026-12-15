# TuxNet-Mail Self-Service Portal Helm Chart

A production-ready [Helm](https://helm.sh) chart for deploying the **TuxNet-Mail Self-Service Portal** using the minimal, security-hardened scratch-based Go container image ([`git.cooltux.net/marko/docker-tuxnetmail-selfservice`](https://git.cooltux.net/marko/docker-tuxnetmail-selfservice)).

[![Helm Version](https://img.shields.io/badge/Helm-v3.x-blue.svg)](https://helm.sh/)
[![App Version](https://img.shields.io/badge/appVersion-0.5.0-orange.svg)](https://git.cooltux.net/marko/docker-tuxnetmail-selfservice)
[![Pod Security](https://img.shields.io/badge/PSS-restricted-brightgreen.svg)](https://kubernetes.io/docs/concepts/security/pod-security-standards/)

---

## Table of Contents

- [TuxNet-Mail Self-Service Portal Helm Chart](#tuxnet-mail-self-service-portal-helm-chart)
  - [Table of Contents](#table-of-contents)
  - [Overview](#overview)
  - [Architecture \& Design](#architecture--design)
  - [Prerequisites](#prerequisites)
  - [Quick Start](#quick-start)
    - [Installing the Chart](#installing-the-chart)
    - [Upgrading the Chart](#upgrading-the-chart)
    - [Uninstalling the Chart](#uninstalling-the-chart)
  - [Configuration via ConfigMap \& Secret](#configuration-via-configmap--secret)
    - [ConfigMap \& Secret Mechanism](#configmap--secret-mechanism)
    - [Supported Environment Variables Reference](#supported-environment-variables-reference)
  - [Chart Configuration Values](#chart-configuration-values)
    - [Controller \& Core Settings](#controller--core-settings)
    - [Image Parameters](#image-parameters)
    - [Metadata \& Service Account](#metadata--service-account)
    - [Networking \& Security](#networking--security)
    - [Environment Variables \& Secrets](#environment-variables--secrets)
    - [Networking \& Exposure (Service \& Ingress)](#networking--exposure-service--ingress)
    - [Gateway API (HTTPRoute \& Gateway)](#gateway-api-httproute--gateway)
    - [Network Policy](#network-policy)
    - [Pod Disruption Budget](#pod-disruption-budget)
    - [Horizontal Pod Autoscaler](#horizontal-pod-autoscaler)
    - [Resources \& Probes](#resources--probes)
    - [Custom Volumes \& Extensibility](#custom-volumes--extensibility)
    - [Scheduling](#scheduling)
  - [Advanced Guides \& Recipes](#advanced-guides--recipes)
    - [1. Using an Existing Secret or CloudNativePG Credentials](#1-using-an-existing-secret-or-cloudnativepg-credentials)
    - [2. Mounting a Custom CA Certificate for PostgreSQL TLS Verification](#2-mounting-a-custom-ca-certificate-for-postgresql-tls-verification)
    - [3. Gateway API (HTTPRoute \& Gateway) Deployment](#3-gateway-api-httproute--gateway-deployment)
      - [Option A: Attaching HTTPRoute to an Existing Cluster Gateway](#option-a-attaching-httproute-to-an-existing-cluster-gateway)
      - [Option B: Creating a Dedicated Gateway with HTTPRoute](#option-b-creating-a-dedicated-gateway-with-httproute)
    - [4. Network Policy Recipes](#4-network-policy-recipes)
      - [Restricting Ingress Traffic](#restricting-ingress-traffic)
      - [Restricting Egress Traffic (DNS \& PostgreSQL)](#restricting-egress-traffic-dns--postgresql)
    - [5. Pod Disruption Budget (PDB) Configurations](#5-pod-disruption-budget-pdb-configurations)
      - [High-Availability Multi-Replica Protection](#high-availability-multi-replica-protection)
      - [Allowing Automated Node Upgrades](#allowing-automated-node-upgrades)
    - [6. Horizontal Pod Autoscaler (HPA) Configurations](#6-horizontal-pod-autoscaler-hpa-configurations)
      - [CPU and Memory Autoscaling](#cpu-and-memory-autoscaling)
      - [Custom Scaling Behavior](#custom-scaling-behavior)
  - [Troubleshooting \& FAQs](#troubleshooting--faqs)
    - [Readiness Probe Fails (`/readyz` Returns HTTP 503)](#readiness-probe-fails-readyz-returns-http-503)
    - [Login or CSRF Validation Fails Over Plain HTTP](#login-or-csrf-validation-fails-over-plain-http)
    - [Users Are Logged Out Randomly With Multiple Replicas](#users-are-logged-out-randomly-with-multiple-replicas)
  - [License](#license)

---

## Overview

The **TuxNet-Mail Self-Service Portal** is a minimal, zero-JavaScript, security-hardened Go web application packaged as a `scratch`-based OCI container for TuxNet-Mail users backed by a PostgreSQL `vmail` database (following the [Thomas Leister Debian Trixie mailserver architecture](https://thomas-leister.de/mailserver-debian-trixie/) adapted to PostgreSQL).

Users can sign in with their email address to:
- Change their mailbox password (verifying `{SHA512-CRYPT}`, `{ARGON2ID}`, `{ARGON2I}`, `{BLF-CRYPT}`, and `{SSHA512}` hashes, and writing Dovecot-compatible `{SHA512-CRYPT}`, `{ARGON2ID}`, or `{BLF-CRYPT}` hashes).
- Create, view, enable/disable, and delete their own prefixed email aliases in `vmail.aliases`.
- Switch seamlessly between German (`DE`) and English (`EN`) UI languages.

---

## Architecture & Design

1. **Stateless Design & Zero-Downtime Rollouts**:
   All persistent mailbox and alias data lives in the external PostgreSQL `vmail` database, and user sessions are stored in signed `HttpOnly` cookies. Because the application requires no local persistent storage (`readOnlyRootFilesystem: true`), the chart defaults to `strategy.type: RollingUpdate` and supports seamless horizontal scaling once a shared `SESSION_SECRET` is configured.

2. **Kubernetes `restricted` Pod Security Standard by Default**:
   The container runs as a static `CGO_ENABLED=0` binary inside a `scratch` image under UID/GID `65532:65532`. Out of the box, the chart enforces `runAsNonRoot: true`, `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, `capabilities.drop: ["ALL"]`, `seccompProfile.type: RuntimeDefault`, and `automountServiceAccountToken: false`.

3. **Separated Configuration (`ConfigMap`) and Credentials (`Secret`)**:
   Non-sensitive settings under `.Values.env` are rendered into a Kubernetes `ConfigMap` (`<fullname>-config`), while sensitive credentials (`DATABASE_URL`, `DB_PASSWORD`, `SESSION_SECRET`) under `.Values.secret.data` are rendered into a separate Kubernetes `Secret` (`<fullname>-secret`), or sourced from an external secret via `secret.existingSecret`, `extraEnv`, or `extraEnvFrom`. SHA256 checksum annotations (`checksum/config` and `checksum/secret`) automatically trigger rolling pod restarts whenever configuration or secrets change.

4. **Dedicated Health Endpoints (`/healthz` & `/readyz`)**:
   - `startupProbe` and `livenessProbe` query `GET /healthz` (returns HTTP `200` when the HTTP server is responsive, independent of transient database hiccups).
   - `readinessProbe` queries `GET /readyz` (returns HTTP `200` when PostgreSQL responds to `PING`, HTTP `503` otherwise), ensuring traffic is only routed to pods with healthy database connectivity.

5. **Modern Ingress & Gateway API Support**:
   Designed to run behind a TLS-terminating reverse proxy with `COOKIE_SECURE: "true"` and `TRUST_PROXY_HEADERS: "true"`. Expose the portal via traditional Kubernetes `Ingress` or the Kubernetes `Gateway API` (`HTTPRoute` and `Gateway`).

---

## Prerequisites

- Kubernetes cluster 1.19+ (or 1.25+ with Gateway API v1 CRDs installed when using `httpRoute`/`gateway`)
- Helm 3.2.0+
- An existing PostgreSQL database with the TuxNet-Mail `vmail` schema (`account`, `aliases`, `domain` tables)
- A cryptographically strong `SESSION_SECRET` (>= 32 characters or >= 64 hex characters, e.g. generated with `openssl rand -hex 32`)

---

## Quick Start

### Installing the Chart

Generate a session secret first:

```bash
export SESSION_SECRET=$(openssl rand -hex 32)
```

Install the chart with the release name `tuxnet-mail-selfservice`:

```bash
helm install tuxnet-mail-selfservice ./charts/tuxnet-mail-selfservice \
  --set env.DB_HOST="postgres.database.svc.cluster.local" \
  --set env.DB_SSLMODE="require" \
  --set secret.data.DB_PASSWORD="your-vmail-db-password" \
  --set secret.data.SESSION_SECRET="$SESSION_SECRET"
```

To install with traditional **Ingress** (TLS) enabled:

```bash
helm install tuxnet-mail-selfservice ./charts/tuxnet-mail-selfservice \
  --set env.DB_HOST="postgres.database.svc.cluster.local" \
  --set secret.data.DB_PASSWORD="your-vmail-db-password" \
  --set secret.data.SESSION_SECRET="$SESSION_SECRET" \
  --set ingress.enabled=true \
  --set ingress.className="nginx" \
  --set ingress.hosts[0].host="mail-portal.example.com" \
  --set ingress.hosts[0].paths[0].path="/" \
  --set ingress.hosts[0].paths[0].pathType="Prefix" \
  --set ingress.tls[0].secretName="mail-portal-tls" \
  --set ingress.tls[0].hosts[0]="mail-portal.example.com"
```

To install using modern **Gateway API (`HTTPRoute` + `Gateway`)**:

```bash
helm install tuxnet-mail-selfservice ./charts/tuxnet-mail-selfservice \
  --set env.DB_HOST="postgres.database.svc.cluster.local" \
  --set secret.data.DB_PASSWORD="your-vmail-db-password" \
  --set secret.data.SESSION_SECRET="$SESSION_SECRET" \
  --set httpRoute.enabled=true \
  --set "httpRoute.hostnames[0]=mail-portal.example.com" \
  --set gateway.enabled=true \
  --set gateway.gatewayClassName="cilium"
```

### Upgrading the Chart

```bash
helm upgrade tuxnet-mail-selfservice ./charts/tuxnet-mail-selfservice -f my-values.yaml
```

### Uninstalling the Chart

```bash
helm uninstall tuxnet-mail-selfservice
```

---

## Configuration via ConfigMap & Secret

### ConfigMap & Secret Mechanism

The chart cleanly separates non-sensitive configuration from credentials:

1. A Kubernetes `ConfigMap` named `<fullname>-config` is generated from non-empty keys in `.Values.env` and injected via `envFrom.configMapRef`.
2. A Kubernetes `Secret` named `<fullname>-secret` is generated from non-empty keys in `.Values.secret.data` (base64-encoded) and injected via `envFrom.secretRef` — unless `.Values.secret.existingSecret` is specified (in which case that pre-existing Secret is referenced instead) or `.Values.secret.create` is set to `false`.
3. Pod annotations include `checksum/config` (and `checksum/secret` when the chart manages the Secret), triggering automatic rolling updates whenever values change.

### Supported Environment Variables Reference

#### Non-Sensitive Variables (`.Values.env` -> ConfigMap)

| Variable                  |        Type        |     Default      | Description                                                                                 |
| :------------------------ | :----------------: | :--------------: | :------------------------------------------------------------------------------------------ |
| `LISTEN_ADDR`             |       String       |    `":8080"`     | HTTP listen address (must match `service.targetPort`).                                      |
| `DB_HOST`                 |       String       |   `"postgres"`   | PostgreSQL host (used when `DATABASE_URL` is unset).                                        |
| `DB_PORT`                 |  String / Integer  |     `"5432"`     | PostgreSQL port.                                                                            |
| `DB_NAME`                 |       String       |    `"vmail"`     | PostgreSQL database name.                                                                   |
| `DB_USER`                 |       String       |    `"vmail"`     | PostgreSQL username.                                                                        |
| `DB_SSLMODE`              |       String       |    `"prefer"`    | PostgreSQL SSL mode (`disable`, `prefer`, `require`, `verify-ca`, `verify-full`).           |
| `DB_SCHEMA`               |       String       |    `"vmail"`     | PostgreSQL schema name.                                                                     |
| `DB_TABLE_ACCOUNT`        |       String       |   `"account"`    | Account table name in `DB_SCHEMA`.                                                          |
| `DB_TABLE_ALIASES`        |       String       |   `"aliases"`    | Aliases table name in `DB_SCHEMA`.                                                          |
| `DB_TABLE_DOMAIN`         |       String       |    `"domain"`    | Domain table name in `DB_SCHEMA`.                                                           |
| `DB_TABLE_TLSPOLICIES`    |       String       | `"tlspolicies"`  | Optional TLS policy table name in `DB_SCHEMA` (admin tab shown only if the table exists).   |
| `CREATE_TLSPOLICIES_TABLE`|  String / Boolean  |    `"false"`     | Automatically create the optional `tlspolicies` table on startup if missing (`true`/`false`).|
| `INITIAL_ADMIN_EMAIL`     |       String       |       `""`       | Initial administrator email address (e.g. `admin@example.net`) when bootstrapping tables.   |
| `PASSWORD_SCHEME`         |       String       | `"SHA512-CRYPT"` | Dovecot hash scheme written on password change (`SHA512-CRYPT`, `ARGON2ID`, `BLF-CRYPT`).   |
| `PASSWORD_ROUNDS`         |  String / Integer  |     `"5000"`     | Rounds for `SHA512-CRYPT` (`1000`–`999999999`).                                             |
| `PASSWORD_MIN_LENGTH`     |  String / Integer  |      `"12"`      | Minimum character length for new passwords (`8`–`128`).                                     |
| `SESSION_TTL`             |       String       |      `"8h"`      | Session lifetime (Go duration).                                                             |
| `COOKIE_SECURE`           |  String / Boolean  |     `"true"`     | Set `Secure` attribute on cookies. Set to `"false"` only for local plain-HTTP development.  |
| `TRUST_PROXY_HEADERS`     |  String / Boolean  |     `"true"`     | Trust `X-Forwarded-For` / `X-Real-IP` for login rate limiting and logging.                  |
| `ALLOW_SENDONLY_LOGIN`    |  String / Boolean  |    `"false"`     | Deny login for accounts with `sendonly = true` unless explicitly enabled.                   |
| `REQUIRE_ALIAS_PREFIX`    |  String / Boolean  |     `"true"`     | Require non-empty `account.prefix` before allowing alias creation.                          |
| `MAX_USER_ALIASES`        |  String / Integer  |      `"20"`      | Default max self-service aliases per user (`1`–`10000`; overridable per account in admin).  |
| `LOGIN_RATE_LIMIT_MAX`    |  String / Integer  |      `"10"`      | Max login attempts per IP within `LOGIN_RATE_LIMIT_WINDOW`.                                 |
| `LOGIN_RATE_LIMIT_WINDOW` |       String       |      `"1m"`      | Sliding window duration for login rate limiting.                                            |
| `LOG_FORMAT`              |       String       |     `"text"`     | Log output format (`text` or `json`).                                                       |
| `LOG_LEVEL`               |       String       |     `"info"`     | Log verbosity (`debug`, `info`, `warn`, `error`).                                           |

#### Sensitive Variables (`.Values.secret.data` -> Secret)

| Variable         |  Type  | Default | Description                                                                                                       |
| :--------------- | :----: | :-----: | :---------------------------------------------------------------------------------------------------------------- |
| `DATABASE_URL`   | String |  `""`   | Full PostgreSQL URI (overrides `DB_*` fields when set).                                                           |
| `DB_PASSWORD`    | String |  `""`   | PostgreSQL password (used when `DATABASE_URL` is unset).                                                          |
| `SESSION_SECRET`         | String |  `""`   | **Required in production.** Secret (>= 32 chars or >= 64 hex chars) for signing session and CSRF cookies.         |
| `INITIAL_ADMIN_PASSWORD` | String |  `""`   | Password for the initial administrator account created when bootstrapping empty tables (paired with `INITIAL_ADMIN_EMAIL`). |

---

## Chart Configuration Values

### Controller & Core Settings

| Parameter                | Description                                                                                               | Default         |
| :----------------------- | :-------------------------------------------------------------------------------------------------------- | :-------------- |
| `replicaCount`           | Number of pods (ignored when `autoscaling.enabled: true`). Set a shared `SESSION_SECRET` for `> 1`.       | `1`             |
| `strategy.type`          | Deployment replacement strategy (`RollingUpdate` or `Recreate`).                                          | `RollingUpdate` |
| `strategy.rollingUpdate` | Optional `maxSurge` and `maxUnavailable` settings when `strategy.type` is `RollingUpdate`.                | *(unset)*       |

### Image Parameters

| Parameter          | Description                                                        | Default                                                |
| :----------------- | :----------------------------------------------------------------- | :----------------------------------------------------- |
| `image.repository` | TuxNet-Mail Self-Service Portal container image repository.        | `git.cooltux.net/marko/docker-tuxnetmail-selfservice`  |
| `image.tag`        | Image tag override (defaults to chart `appVersion`, i.e. `0.5.0`). | `""`                                                   |
| `image.pullPolicy` | Image pull policy (`IfNotPresent`, `Always`, `Never`).             | `IfNotPresent`                                         |
| `imagePullSecrets` | Secrets for private registry access.                               | `[]`                                                   |

### Metadata & Service Account

| Parameter                                     | Description                         | Default |
| :-------------------------------------------- | :---------------------------------- | :------ |
| `nameOverride`                                | Override chart name.                | `""`    |
| `fullnameOverride`                            | Override fully qualified app name.  | `""`    |
| `serviceAccount.create`                       | Whether to create a ServiceAccount. | `true`  |
| `serviceAccount.name`                         | Name of the ServiceAccount to use.  | `""`    |
| `serviceAccount.annotations`                  | Annotations for the ServiceAccount. | `{}`    |
| `serviceAccount.automountServiceAccountToken` | Mount Kubernetes API token in pod.  | `false` |

### Networking & Security

| Parameter            | Description                                                                         | Default                         |
| :------------------- | :---------------------------------------------------------------------------------- | :------------------------------ |
| `hostNetwork`        | Run pod on the host network.                                                        | `false`                         |
| `dnsPolicy`          | DNS policy (`ClusterFirstWithHostNet` when `hostNetwork: true`).                    | `""`                            |
| `podSecurityContext` | Pod-level security context (`restricted` PSS: UID/GID `65532`, `RuntimeDefault`).   | *(hardened `restricted` PSS)*   |
| `securityContext`    | Container security context (`readOnlyRootFilesystem`, drop `ALL`, no priv esc).     | *(hardened `restricted` PSS)*   |
| `podAnnotations`     | Custom annotations for the pod template.                                            | `{}`                            |
| `podLabels`          | Custom labels for the pod template.                                                 | `{}`                            |

### Environment Variables & Secrets

| Parameter               | Description                                                                        | Default                 |
| :---------------------- | :--------------------------------------------------------------------------------- | :---------------------- |
| `env`                   | Map of non-sensitive key-value pairs written to ConfigMap and injected.            | *(See env table above)* |
| `configMapAnnotations`  | Annotations for the generated ConfigMap.                                           | `{}`                    |
| `secret.create`         | Whether to create a chart-managed Kubernetes Secret for `secret.data`.             | `true`                  |
| `secret.existingSecret` | Existing Secret name to inject via `envFrom.secretRef` (disables Secret creation). | `""`                    |
| `secret.annotations`    | Annotations for the generated Secret.                                              | `{}`                    |
| `secret.data`           | Map of sensitive env vars (`DATABASE_URL`, `DB_PASSWORD`, `SESSION_SECRET`).       | *(Empty strings)*       |
| `extraEnv`              | Additional direct environment variables (e.g., from `secretKeyRef`).               | `[]`                    |
| `extraEnvFrom`          | Additional existing ConfigMaps or Secrets to inject via `envFrom`.                 | `[]`                    |

### Networking & Exposure (Service & Ingress)

| Parameter                               | Description                                                                            | Default                    |
| :-------------------------------------- | :------------------------------------------------------------------------------------- | :------------------------- |
| `service.type`                          | Kubernetes service type (`ClusterIP`, `NodePort`, `LoadBalancer`).                     | `ClusterIP`                |
| `service.port`                          | HTTP service port.                                                                     | `8080`                     |
| `service.targetPort`                    | Container HTTP target port (must match `env.LISTEN_ADDR`).                             | `8080`                     |
| `service.allocateLoadBalancerNodePorts` | Allocate NodePorts when `service.type` is `LoadBalancer` (`true` or `false`).          | `true`                     |
| `service.loadBalancerIP`                | Static IP address to request when `service.type` is `LoadBalancer`.                    | `""`                       |
| `service.loadBalancerClass`             | Optional LoadBalancer class name when `service.type` is `LoadBalancer`.                | `""`                       |
| `service.loadBalancerSourceRanges`      | List of CIDR ranges allowed to access the LoadBalancer.                                | `[]`                       |
| `service.externalTrafficPolicy`         | External traffic policy (`Cluster` or `Local`) when type is `NodePort`/`LoadBalancer`. | `""`                       |
| `service.nodePorts.http`                | Explicit NodePort for HTTP when type is `NodePort` or `LoadBalancer`.                  | `""`                       |
| `service.annotations`                   | Annotations for the Service.                                                           | `{}`                       |
| `service.extraPorts`                    | List of additional ports to expose on the Service.                                     | `[]`                       |
| `ingress.enabled`                       | Enable Ingress resource.                                                               | `false`                    |
| `ingress.className`                     | Ingress class name (e.g. `nginx`, `traefik`).                                          | `""`                       |
| `ingress.annotations`                   | Ingress annotations (e.g. TLS issuers).                                                | `{}`                       |
| `ingress.hosts`                         | Ingress host rules and paths.                                                          | `[mail-selfservice.local]` |
| `ingress.tls`                           | TLS secrets configuration.                                                             | `[]`                       |

### Gateway API (HTTPRoute & Gateway)

| Parameter                  | Description                                                                                     | Default     |
| :------------------------- | :---------------------------------------------------------------------------------------------- | :---------- |
| `httpRoute.enabled`        | Enable Kubernetes Gateway API `HTTPRoute` resource.                                             | `false`     |
| `httpRoute.annotations`    | Annotations to attach to the `HTTPRoute`.                                                       | `{}`        |
| `httpRoute.hostnames`      | List of hostnames matched by the route (e.g. `["mail-portal.example.com"]`).                    | `[]`        |
| `httpRoute.parentRefs`     | Parent Gateways to attach to. Defaults to chart Gateway if `gateway.enabled`.                   | `[]`        |
| `httpRoute.rules`          | Custom routing rules list. Defaults to path `/` routing to the HTTP service.                    | `[]`        |
| `gateway.enabled`          | Whether to create a managed `Gateway` object alongside the `HTTPRoute`.                         | `false`     |
| `gateway.annotations`      | Annotations to attach to the `Gateway`.                                                         | `{}`        |
| `gateway.gatewayClassName` | GatewayClass name (`cilium`, `envoy-gateway`, `istio`, `nginx`). Required if `gateway.enabled`. | `""`        |
| `gateway.listeners`        | List of listener definitions for the Gateway.                                                   | `[HTTP:80]` |
| `gateway.addresses`        | Specific IP/hostname addresses requested for the Gateway.                                       | `[]`        |

### Network Policy

| Parameter                   | Description                                                                             | Default             |
| :-------------------------- | :-------------------------------------------------------------------------------------- | :------------------ |
| `networkPolicy.annotations` | Annotations to attach to the NetworkPolicy.                                             | `{}`                |
| `networkPolicy.policyTypes` | List of policy types to enforce (`Ingress`, `Egress`).                                  | `[Ingress, Egress]` |
| `networkPolicy.ingress`     | Ingress rules for incoming traffic (by default allows all incoming traffic via `[{}]`). | `[{}]`              |
| `networkPolicy.egress`      | Egress rules for outgoing traffic (by default allows all outgoing traffic via `[{}]`).  | `[{}]`              |

### Pod Disruption Budget

| Parameter                                        | Description                                                                                                 | Default |
| :----------------------------------------------- | :---------------------------------------------------------------------------------------------------------- | :------ |
| `podDisruptionBudget.enabled`                    | Enable PodDisruptionBudget resource.                                                                        | `false` |
| `podDisruptionBudget.annotations`                | Annotations to attach to the PodDisruptionBudget.                                                           | `{}`    |
| `podDisruptionBudget.minAvailable`               | Minimum number or percentage of pods that must remain available (mutually exclusive with `maxUnavailable`). | `""`    |
| `podDisruptionBudget.maxUnavailable`             | Maximum number or percentage of pods that can be unavailable (mutually exclusive with `minAvailable`).      | `""`    |
| `podDisruptionBudget.unhealthyPodEvictionPolicy` | Unhealthy pod eviction policy for Kubernetes 1.27+ (`IfHealthyBudget` or `AlwaysAllow`).                    | `""`    |

### Horizontal Pod Autoscaler

| Parameter                                       | Description                                                                                   | Default |
| :---------------------------------------------- | :-------------------------------------------------------------------------------------------- | :------ |
| `autoscaling.enabled`                           | Enable HorizontalPodAutoscaler (`autoscaling/v2`) resource.                                   | `false` |
| `autoscaling.annotations`                       | Annotations to attach to the HorizontalPodAutoscaler.                                         | `{}`    |
| `autoscaling.minReplicas`                       | Minimum number of pod replicas.                                                               | `1`     |
| `autoscaling.maxReplicas`                       | Maximum number of pod replicas.                                                               | `5`     |
| `autoscaling.targetCPUUtilizationPercentage`    | Target average CPU utilization percentage across pods.                                        | `80`    |
| `autoscaling.targetMemoryUtilizationPercentage` | Target average memory utilization percentage across pods (leave empty to disable).            | `""`    |
| `autoscaling.customMetrics`                     | Additional custom or external metric specifications (`autoscaling/v2`).                       | `[]`    |
| `autoscaling.behavior`                          | Custom `scaleUp` / `scaleDown` stabilization windows and scaling policies (`autoscaling/v2`). | `{}`    |

### Resources & Probes

| Parameter                   | Description                                                 | Default                        |
| :-------------------------- | :---------------------------------------------------------- | :----------------------------- |
| `resources.limits.cpu`      | Container CPU limit.                                        | `250m`                         |
| `resources.limits.memory`   | Container Memory limit.                                     | `128Mi`                        |
| `resources.requests.cpu`    | Container CPU request.                                      | `25m`                          |
| `resources.requests.memory` | Container Memory request.                                   | `32Mi`                         |
| `startupProbe`              | Probe allowing startup grace period before liveness checks. | Enabled (`httpGet` `/healthz`) |
| `livenessProbe`             | Periodic check confirming the HTTP server is alive.         | Enabled (`httpGet` `/healthz`) |
| `readinessProbe`            | Periodic check confirming PostgreSQL connectivity (`PING`). | Enabled (`httpGet` `/readyz`)  |

### Custom Volumes & Extensibility

| Parameter           | Description                                                      | Default |
| :------------------ | :--------------------------------------------------------------- | :------ |
| `extraVolumes`      | Additional volumes to mount into the pod (e.g. TLS CA bundles).  | `[]`    |
| `extraVolumeMounts` | Mounts for `extraVolumes`.                                       | `[]`    |
| `initContainers`    | List of initContainers to run before the portal starts.          | `[]`    |
| `extraContainers`   | List of sidecar containers.                                      | `[]`    |

### Scheduling

| Parameter      | Description                                | Default |
| :------------- | :----------------------------------------- | :------ |
| `nodeSelector` | Node labels for pod assignment.            | `{}`    |
| `tolerations`  | Tolerations for node taints.               | `[]`    |
| `affinity`     | Pod/node affinity and anti-affinity rules. | `{}`    |

---

## Advanced Guides & Recipes

### 1. Using an Existing Secret or CloudNativePG Credentials

#### Option A: Single Pre-Existing Secret (`secret.existingSecret`)

Create a Kubernetes Secret (or sync one via External Secrets Operator / SealedSecrets) containing `DB_PASSWORD` (or `DATABASE_URL`) and `SESSION_SECRET`:

```bash
kubectl create secret generic tuxnet-mail-selfservice-credentials \
  --from-literal=DB_PASSWORD='strong-db-password' \
  --from-literal=SESSION_SECRET="$(openssl rand -hex 32)"
```

Reference it in `values.yaml`:

```yaml
secret:
  existingSecret: "tuxnet-mail-selfservice-credentials"
```

#### Option B: Mapping Separate Secrets (e.g. CloudNativePG `vmail-db-app`)

When database credentials live in an operator-managed Secret whose keys differ from `DB_PASSWORD`, disable chart Secret creation (or leave `secret.data.DB_PASSWORD` empty) and map keys with `extraEnv`:

```yaml
secret:
  create: false

env:
  DB_HOST: "vmail-db-rw.database.svc.cluster.local"
  DB_SSLMODE: "require"

extraEnv:
  - name: DB_PASSWORD
    valueFrom:
      secretKeyRef:
        name: vmail-db-app
        key: password
  - name: SESSION_SECRET
    valueFrom:
      secretKeyRef:
        name: tuxnet-mail-session
        key: session-secret
```

### 2. Mounting a Custom CA Certificate for PostgreSQL TLS Verification

When using `DB_SSLMODE: "verify-ca"` or `"verify-full"` with an internal PKI or CloudNativePG CA certificate, mount the CA certificate using `extraVolumes` and `extraVolumeMounts` and point `PGSSLROOTCERT` (or `DATABASE_URL` with `sslrootcert=...`) to it:

```yaml
env:
  DB_HOST: "vmail-db-rw.database.svc.cluster.local"
  DB_SSLMODE: "verify-full"
  PGSSLROOTCERT: "/etc/ssl/certs/postgres-ca.crt"

extraVolumes:
  - name: postgres-ca
    secret:
      secretName: vmail-db-ca

extraVolumeMounts:
  - name: postgres-ca
    mountPath: /etc/ssl/certs/postgres-ca.crt
    subPath: ca.crt
    readOnly: true
```

### 3. Gateway API (HTTPRoute & Gateway) Deployment

#### Option A: Attaching HTTPRoute to an Existing Cluster Gateway

```yaml
ingress:
  enabled: false

httpRoute:
  enabled: true
  hostnames:
    - "mail-portal.example.com"
  parentRefs:
    - name: shared-gateway
      namespace: gateway-system
      sectionName: https
```

#### Option B: Creating a Dedicated Gateway with HTTPRoute

```yaml
ingress:
  enabled: false

httpRoute:
  enabled: true
  hostnames:
    - "mail-portal.example.com"

gateway:
  enabled: true
  gatewayClassName: "cilium"
  listeners:
    - name: http
      port: 80
      protocol: HTTP
      allowedRoutes:
        namespaces:
          from: Same
```

### 4. Network Policy Recipes

#### Restricting Ingress Traffic

To allow incoming HTTP traffic on port `8080` only from `ingress-nginx`:

```yaml
networkPolicy:
  policyTypes:
    - Ingress
    - Egress
  ingress:
    - from:
        - namespaceSelector:
            matchLabels:
              kubernetes.io/metadata.name: ingress-nginx
      ports:
        - protocol: TCP
          port: 8080
  egress:
    - {}
```

#### Restricting Egress Traffic (DNS & PostgreSQL)

Because the portal only talks to PostgreSQL (and DNS for service resolution), you can lock down egress tightly:

```yaml
networkPolicy:
  policyTypes:
    - Ingress
    - Egress
  egress:
    # Allow DNS resolution
    - to:
        - namespaceSelector:
            matchLabels:
              kubernetes.io/metadata.name: kube-system
          podSelector:
            matchLabels:
              k8s-app: kube-dns
      ports:
        - protocol: UDP
          port: 53
        - protocol: TCP
          port: 53
    # Allow outbound PostgreSQL traffic to the vmail database
    - to:
        - namespaceSelector:
            matchLabels:
              kubernetes.io/metadata.name: database
          podSelector:
            matchLabels:
              cnpg.io/cluster: vmail-db
      ports:
        - protocol: TCP
          port: 5432
```

### 5. Pod Disruption Budget (PDB) Configurations

#### High-Availability Multi-Replica Protection

```yaml
replicaCount: 2

podDisruptionBudget:
  enabled: true
  minAvailable: 1
```

#### Allowing Automated Node Upgrades

```yaml
podDisruptionBudget:
  enabled: true
  maxUnavailable: 1
  unhealthyPodEvictionPolicy: AlwaysAllow
```

### 6. Horizontal Pod Autoscaler (HPA) Configurations

> **Important**: Always configure a shared `SESSION_SECRET` (via `secret.data.SESSION_SECRET`, `secret.existingSecret`, or `extraEnv`) when running more than 1 replica so that signed session and CSRF cookies validate across all pods.

#### CPU and Memory Autoscaling

```yaml
autoscaling:
  enabled: true
  minReplicas: 2
  maxReplicas: 5
  targetCPUUtilizationPercentage: 75
  targetMemoryUtilizationPercentage: 80
```

#### Custom Scaling Behavior

```yaml
autoscaling:
  enabled: true
  minReplicas: 2
  maxReplicas: 6
  targetCPUUtilizationPercentage: 80
  behavior:
    scaleDown:
      stabilizationWindowSeconds: 300
      policies:
        - type: Pods
          value: 1
          periodSeconds: 60
    scaleUp:
      stabilizationWindowSeconds: 0
      policies:
        - type: Percent
          value: 100
          periodSeconds: 15
```

---

## Troubleshooting & FAQs

### Readiness Probe Fails (`/readyz` Returns HTTP 503)

`/readyz` executes a PostgreSQL `PING` against the configured database. Check:
1. `env.DB_HOST`, `env.DB_PORT`, `env.DB_NAME`, `env.DB_USER`, and `env.DB_SSLMODE` (or `secret.data.DATABASE_URL`).
2. That `DB_PASSWORD` is correctly provided in the Secret and matches the `vmail` PostgreSQL role.
3. That `networkPolicy.egress` (and any database-side NetworkPolicy) allows TCP port `5432` to PostgreSQL and DNS on port `53`.
4. Pod logs (`kubectl logs deploy/<fullname>`) — set `env.LOG_LEVEL: "debug"` temporarily for verbose diagnostics.

### Login or CSRF Validation Fails Over Plain HTTP

By default, `env.COOKIE_SECURE` is `"true"`, which instructs browsers not to send session or CSRF cookies over unencrypted `http://` connections (such as `kubectl port-forward` or a local non-TLS test cluster).
- In production, always terminate TLS at your Ingress or Gateway.
- For local plain-HTTP testing only, set `--set env.COOKIE_SECURE="false"`.

### Users Are Logged Out Randomly With Multiple Replicas

If `SESSION_SECRET` is unset, each pod generates its own ephemeral secret at startup, causing session cookies signed by one replica to be rejected by other replicas. Set a shared `SESSION_SECRET` (at least 32 characters or 64 hex characters via `openssl rand -hex 32`) using `secret.existingSecret` or `secret.data.SESSION_SECRET`.

---

## License

This Helm chart is licensed under the Apache 2.0 License.
