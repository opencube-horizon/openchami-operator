// Copyright © 2026 OpenCHAMI a Series of LF Projects, LLC
//
// SPDX-License-Identifier: MIT

package reconcilers

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	networkingv1 "k8s.io/api/networking/v1"
	apimeta "k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/record"
	"sigs.k8s.io/controller-runtime/pkg/client"

	openchamiv1alpha1 "github.com/openchami/openchami-operator/api/v1alpha1"
	"github.com/openchami/openchami-operator/internal/conditions"
	"github.com/openchami/openchami-operator/internal/networkprobe"
)

// RunbookURL returns the canonical runbook URL for a given Event reason.
// All operator Events must link to a runbook.
func RunbookURL(reason string) string {
	slug := strings.ToLower(strings.ReplaceAll(reason, "_", "-"))
	return "https://openchami.org/docs/ops/" + slug
}

// RecordConditionEvent records a Kubernetes Event with a runbook URL appended.
// All sub-reconcilers must use this function. Never call recorder.Event directly.
func RecordConditionEvent(
	recorder record.EventRecorder,
	obj client.Object,
	eventType, reason, message string,
) {
	full := fmt.Sprintf("%s — Runbook: %s", message, RunbookURL(reason))
	recorder.Event(obj, eventType, reason, full)
}

// EffectiveNodeSelector returns the computed nodeSelector for CoreDHCP
// (probeType="provision") or Magellan (probeType="bmc").
//
// When spec.networkProbe.enabled is true, returns a label selector based
// on the probe-applied node labels, which are set automatically by the
// network probe DaemonSet.
//
// When spec.networkProbe.enabled is false, returns the manually specified
// NodeSelector from the relevant service spec.
func EffectiveNodeSelector(
	cp *openchamiv1alpha1.OpenCHAMIControlPlane,
	probeType string, // "provision" or "bmc"
) map[string]string {
	if cp.Spec.NetworkProbe.Enabled {
		key := fmt.Sprintf(probeNetworkReadyLabelFmt,
			cp.Spec.ClusterName, probeType)
		return map[string]string{
			key: probeLabelValueTrue,
			networkprobe.RevisionLabel(cp.Spec.ClusterName, probeType): probeTargetConfig(cp, probeType).Revision(),
		}
	}
	switch probeType {
	case probeTypeProvision:
		return cp.Spec.Services.CoreDHCP.NodeSelector
	case probeTypeBMC:
		return cp.Spec.Services.Magellan.NodeSelector
	}
	return nil
}

// probeTargetConfig is shared by environment construction and node selection.
func probeTargetConfig(cp *openchamiv1alpha1.OpenCHAMIControlPlane, kind string) networkprobe.Target {
	t := cp.Spec.NetworkProbe.ProvisionNetwork
	if kind == probeTypeBMC {
		t = cp.Spec.NetworkProbe.BMCNetwork
	}
	return probeConfig(t)
}

func probeConfig(t *openchamiv1alpha1.NetworkProbeTarget) networkprobe.Target {
	if t == nil {
		return networkprobe.Target{}
	}
	return networkprobe.Target{Subnet: t.Subnet, Host: t.ValidateHost, Port: int(t.ValidatePort), Timeout: t.ValidateTimeout}
}

func probeGateReady(cp *openchamiv1alpha1.OpenCHAMIControlPlane, kind string) bool {
	if !cp.Spec.NetworkProbe.Enabled {
		return true
	}
	condition := apimeta.FindStatusCondition(cp.Status.Conditions, conditions.ConditionNetworkProbeReady)
	return condition != nil && condition.Status == metav1.ConditionTrue && condition.ObservedGeneration == cp.Generation &&
		cp.Spec.NetworkProbe.IntervalSeconds >= 0 && probeTargetConfig(cp, kind).Validate() == nil
}

const (
	probeGateFieldManager = fieldManager + "-probe-gate"
	probeSpecKey          = "spec"
)

func selectorMap(selector map[string]string) map[string]any {
	result := make(map[string]any, len(selector))
	for key, value := range selector {
		result[key] = value
	}
	return result
}

// ControlPlaneNamespace returns the canonical Kubernetes namespace for a cluster.
func ControlPlaneNamespace(cp *openchamiv1alpha1.OpenCHAMIControlPlane) string {
	return "openchami-" + cp.Spec.ClusterName
}

// SecretName returns the canonical name for a per-cluster Kubernetes Secret
// (also used as the VSO destination Secret name).
func SecretName(cp *openchamiv1alpha1.OpenCHAMIControlPlane, suffix string) string {
	return "openchami-" + cp.Spec.ClusterName + "-" + suffix
}

var boolTrue = true

// SuffixSMDDB, SuffixBootServiceDB, SuffixS3Credentials, etc. name the
// standard VSO-synced secrets in each cluster namespace.
//
// Database credentials are split per-service so CNPG's managed.roles
// declarative role management (introduced 2026-05-08, modeled on
// kube-deploy) can reference each service role's password Secret
// directly. Each per-service Secret carries `username` and `password`
// keys — the kubernetes.io/basic-auth shape CNPG and the consumer
// Deployments both expect.
const (
	kubernetesServiceName      = "kubernetes"
	kubernetesServiceNamespace = "default"

	SuffixSMDDB                  = "smd-db"
	SuffixBootServiceDB          = "boot-service-db"
	SuffixS3Credentials          = "s3-credentials"
	SuffixLogCredentials         = "log-credentials"
	SuffixTokensmithOIDC         = "tokensmith-oidc"
	SuffixBootServiceBootstr     = "boot-service-bootstrap-token"
	SuffixMetadataServiceBootstr = "metadata-service-bootstrap-token"

	// SuffixServiceIdentityCA is the secret holding the per-cluster
	// service-identity CA (kubernetes.io/tls keys plus a ca.crt copy).
	// Mirrored into a ConfigMap of the same name so BackendTLSPolicy's
	// caCertificateRefs (Core support: ConfigMap with key ca.crt) can
	// reference it without granting envoy gateway Secret read access.
	SuffixServiceIdentityCA = "service-identity-ca"

	// SuffixTokensmithServerTLS is the secret holding tokensmith's
	// HTTPS server cert+key (signed by the service-identity CA).
	// Mounted into the tokensmith pod at TOKENSMITH_TLS_CERT_FILE /
	// TOKENSMITH_TLS_KEY_FILE.
	SuffixTokensmithServerTLS = "tokensmith-server-tls"

	// SuffixBootServiceIdentity and SuffixMetadataServiceIdentity are
	// the secrets holding per-consumer mTLS client certs whose
	// Subject.CommonName matches the tokensmith bootstrap-token-policy
	// subject. The consumer's tokensmith client library presents
	// these to tokensmith's /service-identity/session endpoint to
	// obtain a fresh access+refresh pair on every startup — replacing
	// the single-use RFC 8693 bootstrap-token flow.
	SuffixBootServiceIdentity     = "boot-service-identity"
	SuffixMetadataServiceIdentity = "metadata-service-identity"

	// SuffixSMDPostgresClient and SuffixStreamingReplicaClient hold the
	// PostgreSQL client certificates of database.clientCertAuth (CN=smd and
	// CN=streaming_replica, see CNPGReplicationUser).
	SuffixSMDPostgresClient      = "smd-postgres-client"
	SuffixStreamingReplicaClient = "streaming-replica-client"

	// CNPGReplicationUser is the PostgreSQL role CloudNativePG replicates as.
	CNPGReplicationUser = "streaming_replica"

	// ServiceIdentityCAKey is the data key the operator stores the
	// CA certificate under in both the CA Secret and the mirrored
	// ConfigMap. Matches the BackendTLSPolicy "Core" support level
	// requirement for ConfigMap CA references.
	ServiceIdentityCAKey = "ca.crt"

	// VaultKeyDBUsername / VaultKeyDBPassword are the keys inside each
	// per-service db Secret. They match what CNPG's RoleConfiguration.PasswordSecret
	// reads (`password`) and what Deployment env-vars map to via
	// SecretKeyRef (`username` for *_DBUSER, `password` for *_DBPASS).
	VaultKeyDBUsername = "username"
	VaultKeyDBPassword = "password"

	// BootstrapTokenKey is the key inside the boot-service bootstrap
	// Secret. boot-service reads its `tokensmith-bootstrap-token` flag
	// from this value via SecretKeyRef.
	BootstrapTokenKey = "token"

	// BootstrapTokenMintedAtAnnotation records when the operator last
	// minted a fresh bootstrap token via tokensmith. The reconciler
	// re-mints when the timestamp is missing or older than
	// bootstrapTokenRefreshAge — see internal/reconcilers/tokensmith.go.
	BootstrapTokenMintedAtAnnotation = "openchami.org/bootstrap-token-minted-at"
)

// Canonical service names. Used as ServiceAccount names, database owners,
// and component-specific secret keys.
const (
	ServiceSMD             = "smd"
	ServiceTokensmith      = "tokensmith"
	ServiceBootService     = "boot-service"
	ServiceMetadataService = "metadata-service"
	ServiceCoreDHCP        = "coredhcp"
	ServiceMagellan        = "magellan"
	ServiceNetworkProbe    = "network-probe"
	ServiceFunicular       = "funicular-collector"
	ServiceLogqCompactor   = "logq-compactor"
	ServiceLogqQuery       = "logq-query"
)

// servicePort returns the canonical container port for an HTTP-facing
// OpenCHAMI service. Used by ServiceURL() to assemble the in-cluster URL
// when no externalEndpoint override is set. Keep in sync with the per-
// reconciler port constants (smdPort, tokensmithPort, bootServicePort,
// metadataServicePort).
func servicePort(svc string) int32 {
	switch svc {
	case ServiceSMD:
		return 27779
	case ServiceTokensmith:
		return 8080
	case ServiceBootService:
		return 27778
	case ServiceMetadataService:
		return 27770
	}
	return 0
}

// ServiceURL returns the canonical http(s) URL for one of cluster's
// services. When a site has set spec.services.<svc>.externalEndpoint, that
// URL is returned verbatim (no path or trailing slash added). Otherwise
// the operator-managed in-cluster URL is returned:
//
//	http://<svc>.openchami-<cluster>.svc.cluster.local:<port>
//
// `svc` must be one of the ServiceSMD/Tokensmith/BootService/MetadataService
// constants; passing any other value returns "" so callers fail loudly.
//
// This helper is the single hook every consumer-side reconciler must use to
// wire upstream URLs into env vars. New consumers must call ServiceURL,
// never the in-cluster template directly, so that externalEndpoint is
// honoured uniformly. The unit test
// TestServiceURL_HonoursExternalEndpoint asserts the override path.
func ServiceURL(cp *openchamiv1alpha1.OpenCHAMIControlPlane, svc string) string {
	if ext := externalEndpointFor(cp, svc); ext != "" {
		return ext
	}
	port := servicePort(svc)
	if port == 0 {
		return ""
	}
	return fmt.Sprintf("http://%s.%s.svc.cluster.local:%d", svc, ControlPlaneNamespace(cp), port)
}

// vaultOIDCProviderPathSuffix is the path Vault serves the shared named
// "openchami" OIDC provider under. Vault mints ID tokens whose `iss` claim is
// the provider's issuer (scheme+host, no path) with THIS suffix appended. Both
// the Vault reconciler (which sets the provider issuer) and the tokensmith
// reconciler (which sets TOKENSMITH_OIDC_PROVIDER) derive their values from
// VaultOIDCIssuerBase / VaultOIDCProviderURL below so the two sides cannot
// drift — a mismatch makes tokensmith's exact-match issuer validation reject
// every Vault-minted token. This name MUST match vaultOIDCProviderName in
// internal/vault/client_vault.go.
const vaultOIDCProviderPathSuffix = "/v1/identity/oidc/provider/openchami"

// VaultAddress returns the URL the operator uses to communicate with the Vault
// API (spec.platform.vault.address). This is the dial address only — it is NOT
// necessarily the same as the canonical OIDC issuer (see VaultOIDCIssuerBase),
// which OIDC clients validate `iss` against. In many deployments Address is an
// in-cluster .svc URL while the issuer is a stable externally-agreed address.
func VaultAddress(cp *openchamiv1alpha1.OpenCHAMIControlPlane) string {
	return strings.TrimSpace(cp.Spec.Platform.Vault.Address)
}

// VaultOIDCIssuerBase returns the scheme+host(+port) the operator writes as the
// `issuer` of the shared named "openchami" Vault OIDC provider. Vault requires
// this to be scheme + host + optional port with NO path; it appends the
// provider path itself when minting the `iss` claim.
//
// It prefers spec.platform.vault.oidcIssuer (the canonical, stable OIDC issuer
// clients reach for token validation) and falls back to
// spec.platform.vault.address when oidcIssuer is unset, preserving the previous
// behavior. This is deliberately distinct from the Vault dial address: the
// operator may talk to Vault over an internal .svc URL while advertising a
// different issuer. The value tokensmith derives for TOKENSMITH_OIDC_PROVIDER
// comes from this same function, so the minted `iss` and tokensmith's expected
// issuer cannot drift. Because the provider is shared, every control plane must
// agree on this issuer; the operator never writes the Vault-global
// identity/oidc/config, so control planes cannot overwrite each other's issuer
// (issue #58), and a disagreement is reported as a conflict rather than
// silently overwritten (see ensureOIDCProvider).
//
// The admission webhook (isValidOIDCIssuer) rejects an oidcIssuer that carries
// userinfo, a path, a query, or a fragment, so a validated oidcIssuer passes
// through here unchanged apart from the explicitly-supported trailing "/". The
// scheme+host reconstruction below is therefore only a defensive normalization
// — chiefly for the address fallback, whose own validation does not forbid a
// trailing path — and must never emit a value with a path component (Vault
// rejects the provider issuer otherwise).
func VaultOIDCIssuerBase(cp *openchamiv1alpha1.OpenCHAMIControlPlane) string {
	source := strings.TrimSpace(cp.Spec.Platform.Vault.OIDCIssuer)
	if source == "" {
		source = VaultAddress(cp)
	}
	u, err := url.Parse(source)
	if err != nil || u.Scheme == "" || u.Host == "" {
		// Fall back to a best-effort trim; a malformed value that reached here
		// (e.g. via the address fallback) was not caught by oidcIssuer
		// validation. Never return a value with a path component.
		return strings.TrimRight(strings.TrimSuffix(source, "/"), "/")
	}
	return u.Scheme + "://" + u.Host
}

// VaultOIDCProviderURL returns the full Vault OIDC provider URL tokensmith uses
// as TOKENSMITH_OIDC_PROVIDER — VaultOIDCIssuerBase plus the provider path
// suffix. This is exactly the `iss` value Vault stamps into tokens issued from
// the shared identity/oidc/provider/openchami provider, so tokensmith's
// exact-match validation succeeds.
func VaultOIDCProviderURL(cp *openchamiv1alpha1.OpenCHAMIControlPlane) string {
	return VaultOIDCIssuerBase(cp) + vaultOIDCProviderPathSuffix
}

// TokensmithBaseURL is the canonical https:// URL the operator advertises
// for tokensmith. Distinct from ServiceURL(cp, ServiceTokensmith) only in
// the scheme — service-identity has already pinned tokensmith's single
// listener to HTTPS, so every consumer and the gateway's JWT provider
// must dial https, never http. When the site has supplied an
// externalEndpoint we honour it verbatim; otherwise we synthesise the
// in-cluster .svc URL with https://.
func TokensmithBaseURL(cp *openchamiv1alpha1.OpenCHAMIControlPlane) string {
	if ext := externalEndpointFor(cp, ServiceTokensmith); ext != "" {
		return ext
	}
	port := servicePort(ServiceTokensmith)
	if port == 0 {
		return ""
	}
	return fmt.Sprintf("https://%s.%s.svc.cluster.local:%d",
		ServiceTokensmith, ControlPlaneNamespace(cp), port)
}

// externalEndpointFor returns spec.services.<svc>.externalEndpoint when set,
// or "" otherwise. Centralised so the per-service spec walking lives in one
// place; callers must not reach into spec.services themselves.
func externalEndpointFor(cp *openchamiv1alpha1.OpenCHAMIControlPlane, svc string) string {
	s := &cp.Spec.Services
	switch svc {
	case ServiceSMD:
		if s.SMD.ExternalEndpoint != nil {
			return *s.SMD.ExternalEndpoint
		}
	case ServiceTokensmith:
		if s.Tokensmith.ExternalEndpoint != nil {
			return *s.Tokensmith.ExternalEndpoint
		}
	case ServiceBootService:
		if s.BootService.ExternalEndpoint != nil {
			return *s.BootService.ExternalEndpoint
		}
	case ServiceMetadataService:
		if s.MetadataService.ExternalEndpoint != nil {
			return *s.MetadataService.ExternalEndpoint
		}
	}
	return ""
}

// ServiceDeployedInCluster reports whether the given service is being
// deployed and managed by the operator for this cluster. False when the
// service is disabled OR when it is provided externally — in either case
// the sub-reconciler should not create Deployment / Service / etc.
// objects for it.
func ServiceDeployedInCluster(cp *openchamiv1alpha1.OpenCHAMIControlPlane, svc string) bool {
	s := &cp.Spec.Services
	switch svc {
	case ServiceSMD:
		return s.SMD.Enabled && s.SMD.ExternalEndpoint == nil
	case ServiceTokensmith:
		return s.Tokensmith.Enabled && s.Tokensmith.ExternalEndpoint == nil
	case ServiceBootService:
		return s.BootService.Enabled && s.BootService.ExternalEndpoint == nil
	case ServiceMetadataService:
		return s.MetadataService.Enabled && s.MetadataService.ExternalEndpoint == nil
	}
	return false
}

// ServiceIdentityCASecretName returns the canonical Secret name for the
// per-cluster service-identity CA (kubernetes.io/tls keys + ca.crt).
func ServiceIdentityCASecretName(cp *openchamiv1alpha1.OpenCHAMIControlPlane) string {
	return SecretName(cp, SuffixServiceIdentityCA)
}

// ServiceIdentityCAConfigMapName returns the canonical ConfigMap name for
// the mirrored CA cert that BackendTLSPolicy references.
func ServiceIdentityCAConfigMapName(cp *openchamiv1alpha1.OpenCHAMIControlPlane) string {
	return SecretName(cp, SuffixServiceIdentityCA)
}

// ServiceIdentityClientCertSecretName returns the canonical Secret name
// for a consumer service's mTLS client cert+key. Maps the service name
// to the canonical suffix; returns "" for non-mTLS services so callers
// can short-circuit at a single point.
func ServiceIdentityClientCertSecretName(cp *openchamiv1alpha1.OpenCHAMIControlPlane, svc string) string {
	switch svc {
	case ServiceBootService:
		return SecretName(cp, SuffixBootServiceIdentity)
	case ServiceMetadataService:
		return SecretName(cp, SuffixMetadataServiceIdentity)
	case ServiceSMD:
		return SecretName(cp, SuffixSMDPostgresClient)
	case CNPGReplicationUser:
		return SecretName(cp, SuffixStreamingReplicaClient)
	}
	return ""
}

// serviceIdentityClientCertMountPath is the in-container directory where
// consumer pods see their mTLS client cert + the trusted CA. tls.crt and
// tls.key come from the per-service Secret; ca.crt comes from the
// service-identity CA Secret. See serviceIdentityVolumesAndMounts for
// the wiring.
const serviceIdentityClientCertMountPath = "/etc/openchami/service-identity"

// serviceIdentityCAMountSubPath is the subPath name inside the
// projected volume that holds the CA cert. Consumer code reads it from
// serviceIdentityClientCertMountPath + "/" + this value.
const serviceIdentityCAMountSubPath = "ca.crt"

// serviceIdentityCertMountSubPath / serviceIdentityKeyMountSubPath are
// the subPath names for the per-service client cert and key inside the
// shared projected volume.
const (
	serviceIdentityCertMountSubPath = "tls.crt"
	serviceIdentityKeyMountSubPath  = "tls.key"
)

// serviceIdentityCertFilePath / serviceIdentityKeyFilePath return the
// in-container absolute paths consumers pass to the tokensmith client
// library via the cert / key flags. The CA cert is consumed through
// the subPath system-trust mount (systemCATrustFilePath), not via an
// env var, so its in-container path is internal to the volume wiring
// and not surfaced here.
func serviceIdentityCertFilePath() string {
	return serviceIdentityClientCertMountPath + "/" + serviceIdentityCertMountSubPath
}
func serviceIdentityKeyFilePath() string {
	return serviceIdentityClientCertMountPath + "/" + serviceIdentityKeyMountSubPath
}

// systemCATrustFilePath is where consumer pods receive a copy of the
// service-identity CA inside the default Go TLS trust scan directory.
// Mounting via subPath drops a single file alongside the image's
// existing /etc/ssl/certs bundle without making the dir writable, so
// Go's loadSystemRoots() picks up our CA on top of the system roots.
// The file basename has to live under /etc/ssl/certs/ — Go's default
// linux cert dir — because we don't set SSL_CERT_DIR (which would
// REPLACE the default list and break trust for any other HTTPS
// endpoint the service talks to, e.g. an external S3).
const systemCATrustFilePath = "/etc/ssl/certs/openchami-service-identity-ca.crt"

// serviceIdentityVolumesAndMounts returns the projected volume + mounts
// every consumer pod needs to use mTLS service-identity. Two mounts:
//
//   - <serviceIdentityClientCertMountPath>/{tls.crt,tls.key,ca.crt}
//     — what the tokensmith client library reads when WithServiceIdentityCertKey
//     is set on the consumer.
//   - /etc/ssl/certs/openchami-service-identity-ca.crt — subPath mount
//     that drops the CA into Go's default trust dir so HTTPS dials to
//     tokensmith (now serving its single port over TLS) verify
//     successfully against the in-namespace CA. Side-effect-free for
//     other HTTPS endpoints since the image's own ca-certificates.crt
//     bundle stays in place.
//
// Returns (vols, mounts, true) when the service has a registered mTLS
// client cert; (nil, nil, false) otherwise. Callers that pass an
// unsupported service name get an empty result and should fall through
// to the legacy bootstrap-token path.
func serviceIdentityVolumesAndMounts(cp *openchamiv1alpha1.OpenCHAMIControlPlane, svc string) ([]corev1.Volume, []corev1.VolumeMount, bool) {
	certSecret := ServiceIdentityClientCertSecretName(cp, svc)
	if certSecret == "" {
		return nil, nil, false
	}
	caSecret := ServiceIdentityCASecretName(cp)

	// Single projected volume so all three files share one in-container
	// directory; a separate single-file subPath mount drops the CA into
	// /etc/ssl/certs for system-trust pickup. Two volumes are needed
	// because subPath mounts cannot live inside a directory mount on
	// some k8s versions (volumeMounts conflict), so we re-source the
	// CA Secret as its own volume for the trust-store mount.
	clientVol := corev1.Volume{
		Name: "service-identity",
		VolumeSource: corev1.VolumeSource{
			Projected: &corev1.ProjectedVolumeSource{
				Sources: []corev1.VolumeProjection{
					{
						Secret: &corev1.SecretProjection{
							LocalObjectReference: corev1.LocalObjectReference{Name: certSecret},
							Items: []corev1.KeyToPath{
								{Key: corev1.TLSCertKey, Path: serviceIdentityCertMountSubPath},
								{Key: corev1.TLSPrivateKeyKey, Path: serviceIdentityKeyMountSubPath},
							},
							Optional: &boolTrue,
						},
					},
					{
						Secret: &corev1.SecretProjection{
							LocalObjectReference: corev1.LocalObjectReference{Name: caSecret},
							Items: []corev1.KeyToPath{
								{Key: ServiceIdentityCAKey, Path: serviceIdentityCAMountSubPath},
							},
							Optional: &boolTrue,
						},
					},
				},
			},
		},
	}
	caVol := corev1.Volume{
		Name: "service-identity-ca",
		VolumeSource: corev1.VolumeSource{
			Secret: &corev1.SecretVolumeSource{
				SecretName: caSecret,
				Items: []corev1.KeyToPath{
					{Key: ServiceIdentityCAKey, Path: serviceIdentityCAMountSubPath},
				},
				Optional: &boolTrue,
			},
		},
	}

	readOnly := true
	clientMount := corev1.VolumeMount{
		Name:      clientVol.Name,
		MountPath: serviceIdentityClientCertMountPath,
		ReadOnly:  readOnly,
	}
	trustMount := corev1.VolumeMount{
		Name:      caVol.Name,
		MountPath: systemCATrustFilePath,
		SubPath:   serviceIdentityCAMountSubPath,
		ReadOnly:  readOnly,
	}
	return []corev1.Volume{clientVol, caVol}, []corev1.VolumeMount{clientMount, trustMount}, true
}

// serviceIdentityCATrustOnly returns the single Volume + VolumeMount
// pair needed by services that have to *trust* tokensmith's HTTPS
// server cert but don't themselves present a client cert. SMD is the
// canonical case — it pulls JWKS from tokensmith over HTTPS to
// validate inbound JWTs, but it isn't an mTLS service-identity
// subject.
//
// Same subPath shape as serviceIdentityVolumesAndMounts uses for its
// CA mount — a single file dropped into /etc/ssl/certs/ so Go's
// loadSystemRoots() picks it up on top of the image's existing
// ca-certificates bundle. No SSL_CERT_DIR override needed.
func serviceIdentityCATrustOnly(cp *openchamiv1alpha1.OpenCHAMIControlPlane) (corev1.Volume, corev1.VolumeMount) {
	vol := corev1.Volume{
		Name: "service-identity-ca",
		VolumeSource: corev1.VolumeSource{
			Secret: &corev1.SecretVolumeSource{
				SecretName: ServiceIdentityCASecretName(cp),
				Items: []corev1.KeyToPath{
					{Key: ServiceIdentityCAKey, Path: serviceIdentityCAMountSubPath},
				},
				Optional: &boolTrue,
			},
		},
	}
	mount := corev1.VolumeMount{
		Name:      vol.Name,
		MountPath: systemCATrustFilePath,
		SubPath:   serviceIdentityCAMountSubPath,
		ReadOnly:  true,
	}
	return vol, mount
}

// BootBucketName returns the S3 bucket name for boot images.
func BootBucketName(cp *openchamiv1alpha1.OpenCHAMIControlPlane) string {
	if cp.Spec.Platform.ObjectStorage.Bucket != "" {
		return cp.Spec.Platform.ObjectStorage.Bucket
	}
	return cp.Spec.ClusterName + "-boot-images"
}

// LogBucketName returns the S3 bucket name for log collection.
func LogBucketName(cp *openchamiv1alpha1.OpenCHAMIControlPlane) string {
	if cp.Spec.Logging.LogBucket != "" {
		return cp.Spec.Logging.LogBucket
	}
	return cp.Spec.ClusterName + "-logs"
}

// SyntaxOnlyExternalCIDR is the placeholder ipBlock used by the *Syntax
// helpers when the configured address is an external hostname that would
// otherwise require DNS resolution. Describe() must not contact remote
// services; consumers that need the resolved peer call the non-Syntax form
// inside Reconcile().
const SyntaxOnlyExternalCIDR = "0.0.0.0/0"

// parseEgressHost extracts the hostname portion of an egress URL. Returns the
// in-cluster .svc.cluster.local namespace peer when the host is a service-DNS
// name; otherwise returns the raw host so callers can decide whether to
// resolve it (Reconcile) or substitute a syntax-only placeholder (Describe).
//
// The bool inCluster is true exactly when peer is non-zero (the namespace
// selector form). When false, host holds the external hostname/IP that
// requires further handling.
func parseEgressHost(addr, kind string) (host string, peer networkingv1.NetworkPolicyPeer, inCluster bool, err error) {
	u, parseErr := url.Parse(addr)
	if parseErr != nil {
		return "", networkingv1.NetworkPolicyPeer{}, false, fmt.Errorf("parsing %s address: %w", kind, parseErr)
	}
	host = u.Hostname()

	if strings.HasSuffix(host, ".svc.cluster.local") {
		parts := strings.Split(host, ".")
		// parts: [service, namespace, svc, cluster, local]
		if len(parts) < 5 {
			return "", networkingv1.NetworkPolicyPeer{}, false, fmt.Errorf("unexpected %s svc hostname: %s", kind, host)
		}
		ns := parts[1]
		return host, networkingv1.NetworkPolicyPeer{
			NamespaceSelector: &metav1.LabelSelector{
				MatchLabels: map[string]string{
					kubernetesMetadataNameLabel: ns,
				},
			},
		}, true, nil
	}
	return host, networkingv1.NetworkPolicyPeer{}, false, nil
}

// resolveExternalPeer turns an external hostname/IP into a /32 ipBlock peer.
// Performs DNS via net.LookupHost — only call from Reconcile paths, never from
// Describe (see VaultEgressPeerSyntax / VersityGWEgressPeerSyntax).
//
// When OPENCHAMI_BEST_EFFORT_DNS=true is set in the environment, an
// unresolvable host degrades to a syntax-only sentinel peer (0.0.0.0/0)
// rather than aborting the entire policy build. This is the off-cluster
// `make dev-run` mode where the operator's local resolver cannot see
// kind-network or compose-network internal hostnames; in-cluster
// deployments (the prod path) leave it unset and stay strict.
func resolveExternalPeer(host, kind string) (networkingv1.NetworkPolicyPeer, error) {
	addrs, err := net.LookupHost(host)
	if err != nil {
		if os.Getenv("OPENCHAMI_BEST_EFFORT_DNS") == "true" { //nolint:goconst // env value, not a label
			return networkingv1.NetworkPolicyPeer{
				IPBlock: &networkingv1.IPBlock{CIDR: SyntaxOnlyExternalCIDR},
			}, nil
		}
		return networkingv1.NetworkPolicyPeer{}, fmt.Errorf("resolving %s host %q: %w", kind, host, err)
	}
	if len(addrs) == 0 {
		return networkingv1.NetworkPolicyPeer{}, fmt.Errorf("%s host %q resolved to no addresses", kind, host)
	}
	return networkingv1.NetworkPolicyPeer{
		IPBlock: &networkingv1.IPBlock{CIDR: addrs[0] + "/32"},
	}, nil
}

// KubernetesAPIEgress carries the discovered egress target(s) for the
// Kubernetes API server: one /32 ipBlock peer per API-server address and the
// concrete TCP port(s) those endpoints actually listen on. Both are read from
// the default/kubernetes EndpointSlices at reconcile time so the CNPG egress
// NetworkPolicy targets the real address:port instead of a hardcoded 443
// (which is wrong on k3s/RKE2 and other distributions that expose 6443).
type KubernetesAPIEgress struct {
	Peers []networkingv1.NetworkPolicyPeer
	Ports []int32
}

// defaultKubernetesAPIPort is the fallback API-server port used only when an
// EndpointSlice omits the port (or, for the syntax/best-effort sentinel path,
// when no slice is read at all). The discovered port from the EndpointSlice
// always takes precedence — see KubernetesAPIEgressPeers.
const defaultKubernetesAPIPort int32 = 443

// KubernetesAPIEgressPeers returns the ipBlock peers and the listening port(s)
// for every address backing the default/kubernetes Service — the real
// API-server endpoint(s).
//
// This resolves the "unknown local value" problem for the CNPG→API egress
// policy: NetworkPolicy is enforced on the post-DNAT destination IP, which the
// kubernetes ClusterIP does NOT match, so a namespaceSelector on "default"
// does not reliably admit API traffic. Discovering the concrete endpoint IPs
// at reconcile time produces a portable, tight rule.
//
// Addresses and ports are read from the EndpointSlices for the
// default/kubernetes Service (selected by the well-known
// kubernetes.io/service-name label). HA control planes expose multiple
// addresses; one /32 peer is emitted per address, deduplicated across slices.
// The port is likewise discovered per slice (6443 on k3s/RKE2, 443 on many
// managed distributions) and deduplicated, so the egress rule targets the
// address:port the API server actually listens on rather than a hardcoded 443.
//
// Reconcile-only: performs a live API read. Describe paths must use
// KubernetesAPIEgressPeersSyntax. When OPENCHAMI_BEST_EFFORT_DNS=true is set
// (the off-cluster `make dev-run` mode), an unreadable/empty result degrades
// to the syntax-only sentinel peer rather than aborting the build, mirroring
// resolveExternalPeer.
func KubernetesAPIEgressPeers(ctx context.Context, c client.Client) (KubernetesAPIEgress, error) {
	var slices discoveryv1.EndpointSliceList
	err := c.List(ctx, &slices,
		client.InNamespace(kubernetesServiceNamespace),
		client.MatchingLabels{discoveryv1.LabelServiceName: kubernetesServiceName},
	)
	bestEffort := os.Getenv("OPENCHAMI_BEST_EFFORT_DNS") == "true" //nolint:goconst // env value, not a label
	if err != nil {
		if bestEffort {
			return KubernetesAPIEgressPeersSyntax(), nil
		}
		return KubernetesAPIEgress{}, fmt.Errorf("listing default/kubernetes endpointslices: %w", err)
	}

	seenAddr := map[string]struct{}{}
	seenPort := map[int32]struct{}{}
	peers := make([]networkingv1.NetworkPolicyPeer, 0)
	ports := make([]int32, 0)
	for i := range slices.Items {
		for _, ep := range slices.Items[i].Endpoints {
			for _, addr := range ep.Addresses {
				if _, dup := seenAddr[addr]; dup {
					continue
				}
				seenAddr[addr] = struct{}{}
				peers = append(peers, networkingv1.NetworkPolicyPeer{
					IPBlock: &networkingv1.IPBlock{CIDR: addr + "/32"},
				})
			}
		}
		for _, port := range slices.Items[i].Ports {
			if port.Port == nil {
				continue
			}
			p := *port.Port
			if _, dup := seenPort[p]; dup {
				continue
			}
			seenPort[p] = struct{}{}
			ports = append(ports, p)
		}
	}
	if len(peers) == 0 {
		if bestEffort {
			return KubernetesAPIEgressPeersSyntax(), nil
		}
		return KubernetesAPIEgress{}, fmt.Errorf("default/kubernetes endpointslices resolved to no addresses")
	}
	// Fall back to the standard HTTPS port only when the slice carried no
	// port information at all — otherwise honour exactly what was discovered.
	if len(ports) == 0 {
		ports = append(ports, defaultKubernetesAPIPort)
	}
	return KubernetesAPIEgress{Peers: peers, Ports: ports}, nil
}

// KubernetesAPIEgressPeersSyntax is the syntax-only counterpart to
// KubernetesAPIEgressPeers for use from Describe paths. It returns the sentinel
// ipBlock 0.0.0.0/0 and the default API port without reading the API,
// preserving the SubReconciler "Describe must not contact any external
// service" contract.
func KubernetesAPIEgressPeersSyntax() KubernetesAPIEgress {
	return KubernetesAPIEgress{
		Peers: []networkingv1.NetworkPolicyPeer{{
			IPBlock: &networkingv1.IPBlock{CIDR: SyntaxOnlyExternalCIDR},
		}},
		Ports: []int32{defaultKubernetesAPIPort},
	}
}

// VaultEgressPeer returns the appropriate NetworkPolicyPeer for Vault egress.
//
// If the Vault address resolves to a .svc.cluster.local hostname, a
// namespaceSelector peer is returned (same-cluster deployment).
// Otherwise the hostname is resolved to an IP and an ipBlock /32 peer
// is returned (cross-cluster deployment).
//
// This helper performs live DNS for external hostnames and so must only be
// called from a Reconcile path. Describe paths must use VaultEgressPeerSyntax.
func VaultEgressPeer(vaultAddress string) (networkingv1.NetworkPolicyPeer, error) {
	host, peer, inCluster, err := parseEgressHost(vaultAddress, "vault")
	if err != nil {
		return networkingv1.NetworkPolicyPeer{}, err
	}
	if inCluster {
		return peer, nil
	}
	return resolveExternalPeer(host, "vault")
}

// VaultEgressPeerSyntax is the syntax-only counterpart to VaultEgressPeer for
// use from Describe paths. For in-cluster .svc.cluster.local addresses it
// returns the same namespaceSelector peer; for external hostnames it returns
// a sentinel ipBlock 0.0.0.0/0 instead of performing DNS, so the SubReconciler
// "Describe must not contact any external service" contract is preserved.
//
// The sentinel is acceptable because Describe output is only ever rendered to
// a human via `ochami-admin describe`; it is never used to apply policies.
func VaultEgressPeerSyntax(vaultAddress string) (networkingv1.NetworkPolicyPeer, error) {
	_, peer, inCluster, err := parseEgressHost(vaultAddress, "vault")
	if err != nil {
		return networkingv1.NetworkPolicyPeer{}, err
	}
	if inCluster {
		return peer, nil
	}
	return networkingv1.NetworkPolicyPeer{
		IPBlock: &networkingv1.IPBlock{CIDR: SyntaxOnlyExternalCIDR},
	}, nil
}

// VersityGWEgressPeer returns the appropriate NetworkPolicyPeer for VersityGW
// (S3-compatible object store) egress.
//
// If the endpoint resolves to a .svc.cluster.local hostname, a
// namespaceSelector peer is returned (same-cluster deployment).
// Otherwise the hostname is resolved to an IP and an ipBlock /32 peer
// is returned (cross-cluster or external deployment).
//
// VersityGW is never deployed by this operator (invariant #1); this helper
// exists solely so the funicular and boot-service NetworkPolicies can permit
// egress to whichever location the cluster admin has provisioned.
//
// Describe paths must use VersityGWEgressPeerSyntax instead.
func VersityGWEgressPeer(endpoint string) (networkingv1.NetworkPolicyPeer, error) {
	host, peer, inCluster, err := parseEgressHost(endpoint, "versitygw")
	if err != nil {
		return networkingv1.NetworkPolicyPeer{}, err
	}
	if inCluster {
		return peer, nil
	}
	return resolveExternalPeer(host, "versitygw")
}

// VersityGWEgressPeerSyntax is the syntax-only counterpart to
// VersityGWEgressPeer for use from Describe paths. See VaultEgressPeerSyntax
// for the rationale.
func VersityGWEgressPeerSyntax(endpoint string) (networkingv1.NetworkPolicyPeer, error) {
	_, peer, inCluster, err := parseEgressHost(endpoint, "versitygw")
	if err != nil {
		return networkingv1.NetworkPolicyPeer{}, err
	}
	if inCluster {
		return peer, nil
	}
	return networkingv1.NetworkPolicyPeer{
		IPBlock: &networkingv1.IPBlock{CIDR: SyntaxOnlyExternalCIDR},
	}, nil
}

// CommonSecurityContext returns the standard restricted security context
// applied to all operator-managed containers.
func CommonSecurityContext() *corev1.SecurityContext {
	allowPrivilegeEscalation := false
	readOnly := true
	nonRoot := true
	uid := int64(65534)
	return &corev1.SecurityContext{
		AllowPrivilegeEscalation: &allowPrivilegeEscalation,
		ReadOnlyRootFilesystem:   &readOnly,
		RunAsNonRoot:             &nonRoot,
		RunAsUser:                &uid,
		Capabilities: &corev1.Capabilities{
			Drop: []corev1.Capability{"ALL"},
		},
		SeccompProfile: &corev1.SeccompProfile{
			Type: corev1.SeccompProfileTypeRuntimeDefault,
		},
	}
}

// CommonPodSecurityContext returns the standard pod-level security context.
func CommonPodSecurityContext() *corev1.PodSecurityContext {
	nonRoot := true
	uid := int64(65534)
	gid := int64(65534)
	return &corev1.PodSecurityContext{
		RunAsNonRoot: &nonRoot,
		RunAsUser:    &uid,
		RunAsGroup:   &gid,
		FSGroup:      &gid,
		SeccompProfile: &corev1.SeccompProfile{
			Type: corev1.SeccompProfileTypeRuntimeDefault,
		},
	}
}

// TmpVolume returns a memory-backed emptyDir volume named "tmp" and its mount.
// All containers must mount /tmp from this volume (readOnlyRootFilesystem=true).
func TmpVolume() (corev1.Volume, corev1.VolumeMount) {
	medium := corev1.StorageMediumMemory
	vol := corev1.Volume{
		Name: "tmp",
		VolumeSource: corev1.VolumeSource{
			EmptyDir: &corev1.EmptyDirVolumeSource{Medium: medium},
		},
	}
	mount := corev1.VolumeMount{Name: "tmp", MountPath: "/tmp"}
	return vol, mount
}

// DataVolumeAt returns a memory-backed emptyDir volume named "data" mounted at
// the supplied path. Services whose binaries write to a relative ./data path
// at startup (boot-service, metadata-service) need this because
// readOnlyRootFilesystem=true makes the image's WORKDIR (typically /app)
// read-only. The mount path therefore has to match the binary's WORKDIR/data
// resolution rather than the literal /data, since the upstream services
// have a viper alias bug — `mapstructure:"data_dir"` on the struct field
// vs. `--data-dir` (with a dash) on the cobra flag, no
// `viper.RegisterAlias("data_dir", "data-dir")` — that makes
// --data-dir / BOOT_SERVICE_DATA_DIR / METADATA_DATA_DIR all silently
// ignored. The only way to redirect storage is to make ./data resolve to
// a writable location, which means matching the WORKDIR.
//
// The volume is per-pod ephemeral; nothing the services write under ./data
// (cache, in-flight session state) should be expected to survive a restart.
func DataVolumeAt(mountPath string) (corev1.Volume, corev1.VolumeMount) {
	medium := corev1.StorageMediumMemory
	vol := corev1.Volume{
		Name: "data",
		VolumeSource: corev1.VolumeSource{
			EmptyDir: &corev1.EmptyDirVolumeSource{Medium: medium},
		},
	}
	mount := corev1.VolumeMount{Name: "data", MountPath: mountPath}
	return vol, mount
}

// DisableServiceLinks returns the constant *bool=false that every operator-
// managed PodSpec sets for EnableServiceLinks. With it true (the kubelet
// default) Kubernetes injects <SERVICE_NAME>_PORT=tcp://...:port environment
// variables for every Service in the namespace into every Pod, which collides
// with viper/cobra-style auto-binding of --port and --host flags in the
// OpenCHAMI services. Disabling these injections is a no-op for code that
// doesn't read them (the cluster DNS still resolves Services by name) and a
// fix for code that does. This is also a CIS benchmark hardening requirement.
func DisableServiceLinks() *bool {
	v := false
	return &v
}
