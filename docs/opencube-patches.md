# OpenCUBE optional deployment modes

These fork patches are opt-in. Existing CRs with Vault, object storage, and
`gatewayClass: envoy` retain upstream behavior.

## Patches

1. **Kubernetes Secrets mode** — omit `spec.platform.vault`. The operator seeds
   the service Secrets itself, never overwriting an existing Secret, and creates
   no Vault Secrets Operator resources.
2. **Standard Gateway mode** — set a non-`envoy` GatewayClass. Only standard
   Gateway API resources and public node-facing routes are emitted. A static IP
   may be requested with `spec.networking.address`.
3. **Cilium ingress identity** — when the `cilium.io/v2` CRD is installed, a
   `CiliumNetworkPolicy` admits the documented reserved `ingress` entity to the
   public-route backends. Kubernetes NetworkPolicy cannot select this identity.
4. **Optional S3** — omit `spec.platform.objectStorage` to disable bucket and S3
   wiring. Otherwise credentials come from `credentialsSecretRef` in the CR's
   namespace and path-style S3 is used.
5. **Persistent boot-service** — its file data lives on a 1 Gi RWO PVC by
   default. The Deployment uses `Recreate`, replicas are fixed to one, and the
   dead database environment variables are absent.
6. **SMD auth and passwordless PostgreSQL** — `services.smd.userOIDC` adds the
   user issuer to TokenSmith's service issuer and marks it external
   (`SMD_AUTH_EXTERNAL_ISSUERS`, needs our SMD and TokenSmith forks): its tokens
   are standard OIDC tokens without TokenSmith's session claims or thumbprint key
   ids. `database.clientCertAuth: true`
   mounts an SMD certificate issued by the per-cluster service-identity CA and
   configures `sslmode=verify-full`.
7. **Persistent TokenSmith identity** — an RSA PKCS#1 signing key is generated
   once in a Secret and passed through `--key-file`; bootstrap and refresh stores
   remain on the TokenSmith PVC.
8. **Current images and explicit storage** — release defaults are SMD v2.20.5,
   TokenSmith v0.4.2, metadata-service v0.2.2, CoreSMD v0.7.2, and boot-service
   v0.1.6. `spec.storageClass` applies to every operator-created PVC.

## CloudNativePG certificate decision

CloudNativePG 1.31 requires `replicationTLSSecret` when a user-provided client CA
does not expose its private key to CNPG. The operator therefore asks cert-manager
to issue both `CN=smd` and `CN=streaming_replica` from the existing per-cluster
service-identity Issuer, sets `clientCASecret` and `replicationTLSSecret`, and
adds `hostssl smd smd all cert`. CNPG continues to generate its server CA as
`<cluster>-ca`; SMD mounts its `ca.crt` for `verify-full` hostname verification.

## Cilium decision

Cilium 1.20 documents Gateway API backend traffic as the reserved identity
`ingress`. The generated Cilium policy therefore uses
`fromEntities: [ingress]`. This allow is additive with the Kubernetes
default-deny policy; a live deployment should still be confirmed with Hubble.

The complete site fixture is `test/fixtures/opencube-controlplane.yaml`.
