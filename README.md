# Sentinel

**Enterprise Access Risk & Policy Simulation**

Sentinel is an identity and access security platform prototype for exploring authorization decisions, identifying risky permissions, and reviewing access requests through an auditable approval workflow.

## Features

- **Policy evaluation:** Deny-by-default RBAC and attribute-based access control (ABAC), with explicit-deny precedence.
- **Policy simulation:** Compare before-and-after policy decisions without modifying stored permissions.
- **Risk analysis:** Explore access-risk findings using sample or supplied policy data.
- **Access governance:** Submit access requests, review tenant-scoped queues, and approve or reject requests with optimistic concurrency checks.
- **Auditability:** MongoDB-backed approval records and transactional audit-chain writes.
- **Identity and security:** Keycloak authentication, JWT-based tenant context, reviewer/admin roles, and OAuth 2.0 authorization-code flow with PKCE.
- **Web interface:** Angular policy and risk explorers, request submission, and reviewer workflows.

## Architecture

```mermaid
flowchart LR
    UI[Angular web application] -->|REST / Bearer JWT| API[Spring Boot API]
    UI -->|OIDC / PKCE| IDP[Keycloak]
    API -->|JWT validation| IDP
    API --> PE[Policy evaluation and simulation]
    API --> RE[Risk analysis]
    API --> AW[Approval and audit services]
    AW --> DB[(MongoDB replica set)]
    TP[Trusted policy service] --> DB
```

The policy engine separates decision logic from persistence and HTTP transport. Approval services use authenticated tenant context and version checks to protect state transitions. A separate trusted-policy service retrieves enabled policies from MongoDB.

## Technology stack

| Layer | Technologies |
| --- | --- |
| Backend | Java 21, Spring Boot, Spring Security, Maven |
| Frontend | Angular 19, TypeScript, RxJS |
| Identity | Keycloak, OAuth 2.0, OpenID Connect, JWT, PKCE |
| Persistence | MongoDB 7, replica-set transactions |
| Testing | JUnit, MockMvc, Node.js test runner, Python unittest |
| Infrastructure | Docker Compose, GitHub Actions |

## Local setup

### Prerequisites

Java 21, Maven, Node.js 22, npm, Docker with Compose, Bash and Python 3.

### 1. Start infrastructure

```bash
git clone https://github.com/anshsaluja/Sentinel.git
cd Sentinel
cp .env.example .env
```

Set unique local values for `KEYCLOAK_ADMIN_USERNAME` and `KEYCLOAK_ADMIN_PASSWORD` in `.env`, then run:

```bash
docker compose up -d
bash scripts/init-mongo-replica.sh
docker compose ps
```

MongoDB must have an elected replica-set primary for approval and audit transactions.

### 2. Configure identity

Open the Keycloak admin console at http://localhost:8081 and use the imported `sentinel` realm. Create separate requester and reviewer users with local credentials. Assign the reviewer role only to the reviewer. The development realm supplies the `tenant_id=local-demo` claim and includes the public `sentinel-angular` client with S256 PKCE.

Realm import runs on first startup; existing realms must be configured separately if settings change.

### 3. Start the API

From the repository root:

```bash
export SENTINEL_OIDC_ISSUER_URI=http://localhost:8081/realms/sentinel
export SPRING_DATA_MONGODB_URI='mongodb://localhost:27017/sentinel?replicaSet=rs0'
cd backend
mvn spring-boot:run
```

### 4. Start the frontend

In a separate terminal, from the repository root:

```bash
cd frontend
npm install
npm start
```

Open http://127.0.0.1:4200 and sign in through Keycloak.

## Example workflow

1. Evaluate a role- and attribute-based policy against a sample access request.
2. Simulate a policy change and compare the resulting access decisions.
3. Explore risk findings for the supplied permissions.
4. Sign in as a requester and submit an access request.
5. Sign in as a reviewer, inspect the queue, and approve or reject the request.
6. Inspect the resulting request state and associated persisted audit records.

## API examples

Authenticated requests use `Authorization: Bearer <access-token>`.

| Method | Endpoint | Purpose |
| --- | --- | --- |
| POST | `/api/v1/policies/evaluate` | Preview a policy decision |
| POST | `/api/v1/policies/simulate` | Compare policy outcomes |
| POST | `/api/v1/approval-requests` | Submit an access request |

Example evaluation body for the local development tenant:

```json
{
  "request": {
    "tenantId": "local-demo",
    "resourceId": "ledger",
    "action": "read",
    "roles": ["analyst"],
    "attributes": {"department": "finance"}
  },
  "rules": [
    {
      "tenantId": "local-demo",
      "resourceId": "ledger",
      "action": "read",
      "roles": ["analyst"],
      "attributes": {"department": "finance"},
      "effect": "ALLOW"
    }
  ]
}
```

## Testing

With the local infrastructure running, execute the backend suite from `backend/` with `mvn verify` (using the environment variables above). From `frontend/`, run `npm install`, `npm test`, and `npm run build`. From the repository root, run:

```bash
python3 -m unittest discover -s scripts -p 'test_*.py'
```

The repository includes policy, authentication, tenant-isolation, approval and frontend regression test sources. See [GitHub Actions](https://github.com/anshsaluja/Sentinel/actions) for available CI results.

## Security and scope

Sentinel is a local-development prototype, not a production identity provider or authorization gateway. Policy previews accept caller-supplied rules and subject attributes; they must not be used to enforce real access. The MongoDB-backed trusted-policy service is separate from the preview endpoints and is not exposed as an authenticated enforcement endpoint. Risk analysis uses supplied data rather than live directory scanning.

The local Compose topology is intended for host-based API execution and loopback access only. Its fixed development tenant mapping is not a production multi-tenant configuration. Keep credentials and tokens out of version control. End-to-end runtime validation is required before relying on the integrated workflow.
