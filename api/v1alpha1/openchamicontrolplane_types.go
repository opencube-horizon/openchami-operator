// Copyright © 2026 OpenCHAMI a Series of LF Projects, LLC
//
// SPDX-License-Identifier: MIT

// v1alpha1 — current storage version. No stability guarantees.
//
//	Review UPGRADE.md on every operator upgrade.
//
// v1beta1  — promoted when stable 2+ releases + production use.
// v1       — promoted after v1beta1 stable 6+ months.
package v1alpha1

import (
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// VaultAuthMethod selects how the operator authenticates to Vault.
// +kubebuilder:validation:Enum=kubernetes;appRole
type VaultAuthMethod string

const (
	VaultAuthMethodKubernetes VaultAuthMethod = "kubernetes"
	VaultAuthMethodAppRole    VaultAuthMethod = "appRole"

	// DefaultTokensmithCLIRedirectURI is the loopback callback used by native
	// CLI clients when a control plane does not specify another redirect URI.
	DefaultTokensmithCLIRedirectURI = "http://127.0.0.1:8250/callback"
	// DefaultTokensmithCLIAssignment permits every Vault identity to authorize
	// the CLI client. Sites can replace it with narrower Vault assignments.
	DefaultTokensmithCLIAssignment = "allow_all"
)

// ImageSpec overrides the default container image for a service.
type ImageSpec struct {
	// +optional
	Repository string `json:"repository,omitempty"`
	// +optional
	Tag string `json:"tag,omitempty"`
	// +kubebuilder:validation:Enum=Always;Never;IfNotPresent
	// +optional
	PullPolicy corev1.PullPolicy `json:"pullPolicy,omitempty"`
}

// ImageStream selects which set of upstream tags the operator picks
// from when a per-service ImageSpec doesn't override the tag.
//
//   - "release" — the curated set of tags shipped with this operator
//     version (see SERVICES.md). Reproducible across reconciles, bumps
//     only when the operator itself is upgraded. Default.
//   - "bleedingEdge" — `:latest` for every service. Each pod restart
//     re-pulls (PullPolicy=Always is applied automatically). Useful
//     for development, never for production.
//   - "pinned" — operator reads tags from Spec.Images.Pinned. Every
//     enabled service must have an entry; validating webhook rejects
//     a CR with gaps.
//
// In all streams, a per-service `image.tag` override still wins. The
// stream only controls the *default* tag used when no override is set.
//
// +kubebuilder:validation:Enum=release;bleedingEdge;pinned
type ImageStream string

const (
	ImageStreamRelease      ImageStream = "release"
	ImageStreamBleedingEdge ImageStream = "bleedingEdge"
	ImageStreamPinned       ImageStream = "pinned"
)

// ImagesSpec controls how the operator picks container image tags
// across the managed service set. The default — empty struct, with
// Stream defaulting to "release" — is the reproducible safe choice.
//
// Streams resolve **tags only**. The image repository for each
// service still comes from the per-service `image.repository`
// override (when set) or the operator-built-in default
// (`ghcr.io/openchami/<name>` for most services).
type ImagesSpec struct {
	// +kubebuilder:default=release
	// +optional
	Stream ImageStream `json:"stream,omitempty"`

	// Pinned is required when Stream=pinned. Keys are the operator's
	// canonical service names: smd, tokensmith, bootService,
	// metadataService, coredhcp, magellan, funicular, networkProbe.
	// Each value is a tag (e.g. "v1.2.3"), not a full image reference.
	// +optional
	Pinned map[string]string `json:"pinned,omitempty"`
}

// ServiceTLSConfig controls TLS termination for a service's HTTP listener.
type ServiceTLSConfig struct {
	// Enabled, when true, configures the service to:
	//   - listen on HTTPS instead of HTTP
	//   - use HTTPS in startup/liveness/readiness probes (Scheme: HTTPS)
	//   - construct service URLs with https:// scheme
	//
	// The operator provisions a server certificate from the service-identity
	// CA and mounts it into the pod. Services must support TLS termination;
	// not all services do. Check service-specific documentation.
	//
	// +kubebuilder:default=false
	// +optional
	Enabled bool `json:"enabled,omitempty"`
}

// ServiceDefaults is embedded in every per-service spec.
type ServiceDefaults struct {
	// +kubebuilder:default=true
	Enabled bool `json:"enabled,omitempty"`

	// Replicas is ignored for DaemonSet and CronJob services.
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=10
	// +kubebuilder:default=2
	Replicas int32 `json:"replicas,omitempty"`

	// +optional
	Image *ImageSpec `json:"image,omitempty"`

	// +optional
	Resources *corev1.ResourceRequirements `json:"resources,omitempty"`

	// TLS controls whether the service listens on HTTPS and uses HTTPS probes.
	// Default is HTTP (TLS.Enabled=false). When enabled, the operator provisions
	// a server certificate from the service-identity CA.
	// +optional
	TLS ServiceTLSConfig `json:"tls,omitempty"`

	// ExternalEndpoint, when set, declares that the service is provided
	// externally (e.g. by a shared platform deployment) rather than by the
	// operator. Consumer services within this cluster will be wired to the
	// supplied URL instead of the in-cluster Service DNS.
	//
	// Setting ExternalEndpoint requires Enabled=false; the validating
	// webhook enforces this. The URL must be an http:// or https:// URL.
	//
	// Not all services support an external endpoint — DHCP is a layer-2/3
	// concern and Magellan is a CronJob; both reject this field.
	//
	// +optional
	ExternalEndpoint *string `json:"externalEndpoint,omitempty"`
}

// DHCPLeaseRange defines a DHCP subnet range to serve.
type DHCPLeaseRange struct {
	// +kubebuilder:validation:Required
	Subnet string `json:"subnet"`
	// +kubebuilder:validation:Required
	Start string `json:"start"`
	// +kubebuilder:validation:Required
	End string `json:"end"`
}

// NetworkProbeTarget describes a network to probe and an optional connectivity check.
type NetworkProbeTarget struct {
	// Subnet must contain a usable local address on an up, non-loopback host interface.
	// +kubebuilder:validation:Required
	Subnet string `json:"subnet"`

	// ValidateHost is an optional IP/hostname to TCP-dial after host attachment passes.
	// When supplied, ValidatePort is required.
	// +optional
	ValidateHost string `json:"validateHost,omitempty"`

	// ValidatePort is the TCP port for the connectivity check.
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=65535
	// +optional
	ValidatePort int32 `json:"validatePort,omitempty"`

	// ValidateTimeout is the dial timeout, e.g. "3s".
	// +optional
	ValidateTimeout string `json:"validateTimeout,omitempty"`
}

// NetworkProbeSpec configures the network reachability probe DaemonSet.
type NetworkProbeSpec struct {
	// +kubebuilder:default=false
	Enabled bool `json:"enabled,omitempty"`

	// IntervalSeconds between successive probes on each node.
	// +kubebuilder:default=300
	// +kubebuilder:validation:Minimum=1
	// +optional
	IntervalSeconds int32 `json:"intervalSeconds,omitempty"`

	// ProvisionNetwork describes the provision/PXE network to probe.
	// Required when Enabled=true and CoreDHCP is enabled.
	// +optional
	ProvisionNetwork *NetworkProbeTarget `json:"provisionNetwork,omitempty"`

	// BMCNetwork describes the BMC network to probe.
	// Required when Enabled=true and Magellan is enabled.
	// +optional
	BMCNetwork *NetworkProbeTarget `json:"bmcNetwork,omitempty"`

	// Image overrides the network-probe container image. The probe runs
	// the /probe binary packaged in the operator image; the default is
	// therefore the operator image itself.
	// +optional
	Image *ImageSpec `json:"image,omitempty"`
}

// VaultSpec configures access to the external Vault instance.
// Vault is never deployed by this operator.
type VaultSpec struct {
	// Address is the URL the operator uses to communicate with the Vault API.
	// +kubebuilder:validation:Required
	Address string `json:"address"`

	// OIDCIssuer is the canonical scheme://host[:port] advertised as the
	// issuer of the shared "openchami" Vault OIDC provider. It is distinct from
	// Address: Address is how the operator dials Vault (often an in-cluster
	// .svc URL), whereas OIDCIssuer is the stable issuer that OIDC clients —
	// including TokenSmith — validate the `iss` claim against and must be able
	// to reach for token verification. It need not be publicly routable, only
	// reachable by those clients and stable across reconciliations. When
	// omitted, it falls back to Address for backwards compatibility. Must be
	// scheme + host + optional port with no path.
	// +optional
	OIDCIssuer string `json:"oidcIssuer,omitempty"`

	// +kubebuilder:default=kubernetes
	AuthMethod VaultAuthMethod `json:"authMethod,omitempty"`

	// AppRoleSecretRef names a Secret containing role_id and secret_id.
	// Required when AuthMethod is appRole.
	// +optional
	AppRoleSecretRef *corev1.LocalObjectReference `json:"appRoleSecretRef,omitempty"`

	// CABundleSecretRef names a Secret with key ca.crt for Vault TLS verification.
	// +optional
	CABundleSecretRef *corev1.LocalObjectReference `json:"caBundleSecretRef,omitempty"`
}

// ObjectStorageSpec configures access to the VersityGW S3-compatible object store.
// VersityGW is never deployed by this operator.
type ObjectStorageSpec struct {
	// +kubebuilder:validation:Required
	Endpoint string `json:"endpoint"`

	// Bucket for boot images. Defaults to "{clusterName}-boot-images".
	// +optional
	Bucket string `json:"bucket,omitempty"`

	// TLSInsecure disables TLS certificate verification (dev/test only).
	// +optional
	TLSInsecure bool `json:"tlsInsecure,omitempty"`

	// CredentialsSecretRef references S3 credentials in the
	// OpenCHAMIControlPlane's namespace. The operator reads the referenced
	// keys for bucket creation and copies them into the managed control-plane
	// namespace for boot-service. The source Secret is never modified.
	// +optional
	CredentialsSecretRef *ObjectStorageCredentialsSecretRef `json:"credentialsSecretRef,omitempty"`
}

// ObjectStorageCredentialsSecretRef identifies the keys holding S3 credentials.
type ObjectStorageCredentialsSecretRef struct {
	// Name is the Secret name in the OpenCHAMIControlPlane's namespace.
	// +kubebuilder:validation:MinLength=1
	Name string `json:"name"`

	// AccessKeyKey is the data key containing the S3 access key.
	// +kubebuilder:default=access-key
	// +optional
	AccessKeyKey string `json:"accessKeyKey,omitempty"`

	// SecretKeyKey is the data key containing the S3 secret key.
	// +kubebuilder:default=secret-key
	// +optional
	SecretKeyKey string `json:"secretKeyKey,omitempty"`
}

// EffectiveAccessKeyKey returns the configured access-key field or its default.
func (r ObjectStorageCredentialsSecretRef) EffectiveAccessKeyKey() string {
	if r.AccessKeyKey == "" {
		return "access-key"
	}
	return r.AccessKeyKey
}

// EffectiveSecretKeyKey returns the configured secret-key field or its default.
func (r ObjectStorageCredentialsSecretRef) EffectiveSecretKeyKey() string {
	if r.SecretKeyKey == "" {
		return "secret-key"
	}
	return r.SecretKeyKey
}

// PlatformSpec references the external infrastructure this cluster depends on.
type PlatformSpec struct {
	// Vault enables the upstream Vault and Vault Secrets Operator backend.
	// When omitted, the operator manages ordinary Kubernetes Secrets directly.
	// +optional
	Vault VaultSpec `json:"vault,omitempty"`

	// ObjectStorage enables S3 bucket reconciliation and boot-service S3 access.
	// +optional
	ObjectStorage ObjectStorageSpec `json:"objectStorage,omitempty"`
}

// PublicRoutesSpec controls which of a service's endpoints the operator's
// Envoy Gateway serves *without* a JWT. Every public endpoint is published
// as an exact-path, GET-only HTTPRoute match; the HTTP method is not
// configurable, so this can only ever open read access. Any other method,
// any path not listed, and any sub-path of a listed path keeps falling
// through to the service's JWT-gated route.
//
// The gateway is not the only line of defence for every service: SMD
// enforces its own authentication, so listing an SMD path that SMD itself
// protects just moves the 401 from Envoy to SMD. boot-service performs no
// inbound authentication, so for it the gateway is the only gate.
type PublicRoutesSpec struct {
	// Enabled toggles the unauthenticated route entirely. When false, every
	// request through the gateway requires a JWT.
	// +kubebuilder:default=true
	// +optional
	Enabled *bool `json:"enabled,omitempty"`

	// Paths replaces the operator's built-in public path list for this
	// service. Each entry is an exact URL path (no wildcards, no query
	// string) and must live under the service's gateway prefix ("/hsm/" for
	// SMD, "/boot/" for boot-service). Empty means "use the built-in list",
	// which mirrors the endpoints the upstream service itself treats as
	// unauthenticated.
	// +kubebuilder:validation:MaxItems=32
	// +kubebuilder:validation:items:MaxLength=256
	// +kubebuilder:validation:items:Pattern=`^/[A-Za-z0-9._~/-]+$`
	// +kubebuilder:validation:XValidation:rule="self.all(p, !p.contains('//') && !p.contains('/./') && !p.contains('/../') && !p.endsWith('/.') && !p.endsWith('/..'))",message="paths must be normalized (no empty, '.' or '..' segments)"
	// +listType=set
	// +optional
	Paths []string `json:"paths,omitempty"`
}

// IsEnabled reports whether the public route should be published. A nil
// Enabled (field omitted, CRD defaulting skipped) means enabled.
func (p PublicRoutesSpec) IsEnabled() bool {
	return p.Enabled == nil || *p.Enabled
}

// SMDSpec configures the SMD (State Management Database) service.
type SMDSpec struct {
	ServiceDefaults `json:",inline"`

	// PublicRoutes controls which SMD endpoints the gateway serves without
	// a JWT. Defaults to the endpoints SMD registers as public (read-only
	// service status/values, GET /hsm/v2/State/Components, and
	// GET /hsm/v2/Inventory/EthernetInterfaces).
	// +kubebuilder:validation:XValidation:rule="!has(self.paths) || self.paths.all(p, p.startsWith('/hsm/'))",message="smd publicRoutes.paths must start with /hsm/"
	// +optional
	PublicRoutes PublicRoutesSpec `json:"publicRoutes,omitempty"`

	// UserOIDC configures SMD to validate user tokens from an external issuer
	// in addition to service tokens issued by TokenSmith.
	// +optional
	UserOIDC *OIDCTrustSpec `json:"userOIDC,omitempty"`
}

// OIDCTrustSpec is an external JWT issuer trusted by SMD.
type OIDCTrustSpec struct {
	// +kubebuilder:validation:Format=uri
	Issuer string `json:"issuer"`
	// +kubebuilder:validation:MinLength=1
	Audience string `json:"audience"`
	// +kubebuilder:validation:Format=uri
	JWKSURL string `json:"jwksURL"`
}

// CLIOIDCConfig configures the public Vault OIDC client used by native CLI
// applications. Vault requires public clients to use PKCE and does not issue a
// client secret for them.
type CLIOIDCConfig struct {
	// RedirectURIs lists the exact callbacks Vault may redirect to after login.
	// Plain HTTP is accepted only for loopback hosts; other callbacks must use
	// HTTPS.
	// +kubebuilder:default={"http://127.0.0.1:8250/callback"}
	// +kubebuilder:validation:MinItems=1
	// +optional
	RedirectURIs []string `json:"redirectURIs,omitempty"`

	// Assignments lists Vault identity OIDC assignments allowed to authorize
	// this client. Vault denies all identities when the list is empty.
	// +kubebuilder:default={"allow_all"}
	// +kubebuilder:validation:MinItems=1
	// +optional
	Assignments []string `json:"assignments,omitempty"`
}

// TokensmithSpec configures the tokensmith OIDC token service.
type TokensmithSpec struct {
	ServiceDefaults `json:",inline"`

	// OIDCProvider selects the upstream OIDC token source.
	// "vault"    — use Vault's identity/oidc engine as the issuer.
	// "external" — use an existing OIDC provider; OIDCIssuerURL required.
	// +kubebuilder:validation:Enum=vault;external
	// +kubebuilder:default=vault
	OIDCProvider string `json:"oidcProvider,omitempty"`

	// OIDCIssuerURL is required when OIDCProvider is "external".
	// +optional
	OIDCIssuerURL string `json:"oidcIssuerURL,omitempty"`

	// OIDCIntrospectionEndpoint overrides the upstream OAuth token introspection
	// endpoint when provider discovery does not advertise one.
	// +optional
	OIDCIntrospectionEndpoint string `json:"oidcIntrospectionEndpoint,omitempty"`

	// CLIOIDC configures a separate public Vault OIDC client for CLI login.
	// CLI users receive this client's public client_id and authenticate with
	// PKCE. They never receive the confidential TokenSmith client_secret.
	// Used only when OIDCProvider is "vault".
	// +optional
	CLIOIDC CLIOIDCConfig `json:"cliOIDC,omitempty"`

	// StorageSize is the size of the persistent RFC 8693 token stores.
	// +kubebuilder:default="1Gi"
	// +optional
	StorageSize resource.Quantity `json:"storageSize,omitempty"`
}

// BootServiceSpec configures the boot-service.
type BootServiceSpec struct {
	ServiceDefaults `json:",inline"`

	// PublicRoutes controls which boot-service endpoints the gateway serves
	// without a JWT. Defaults to the node-facing boot script and the
	// service status/version endpoints under /boot/v1.
	// +kubebuilder:validation:XValidation:rule="!has(self.paths) || self.paths.all(p, p.startsWith('/boot/'))",message="bootService publicRoutes.paths must start with /boot/"
	// +optional
	PublicRoutes PublicRoutesSpec `json:"publicRoutes,omitempty"`

	// HTTPBootScript serves GET /boot/v1/bootscript on the gateway's
	// plain-HTTP listener in addition to HTTPS, so iPXE builds that don't
	// trust the gateway CA can fetch their boot script. Every other HTTP
	// request is still redirected to HTTPS. Only takes effect while
	// /boot/v1/bootscript is a public route (publicRoutes).
	// +kubebuilder:default=true
	// +optional
	HTTPBootScript *bool `json:"httpBootScript,omitempty"`

	// StorageSize is the size of the persistent file-backed data volume.
	// boot-service v0.1.6 requires one replica because the volume is RWO.
	// +kubebuilder:default="1Gi"
	// +optional
	StorageSize resource.Quantity `json:"storageSize,omitempty"`
}

// HTTPBootScriptEnabled reports whether the boot script should also be
// served over plain HTTP. A nil HTTPBootScript (field omitted, CRD
// defaulting skipped) means enabled.
func (b BootServiceSpec) HTTPBootScriptEnabled() bool {
	return b.HTTPBootScript == nil || *b.HTTPBootScript
}

// MetadataServiceSpec configures the metadata (cloud-init) service.
type MetadataServiceSpec struct {
	ServiceDefaults `json:",inline"`

	// PreserveClientIP exposes metadata-service as a NodePort Service with
	// `externalTrafficPolicy: Local`, so the per-node source IP that
	// cloud-init / metadata-service uses to identify the requesting node
	// is preserved end-to-end. Default false: traffic flows through the
	// Envoy Gateway and the operator-managed Service stays ClusterIP.
	//
	// Set this to true in deployments where compute nodes reach
	// metadata-service directly over L2/L3 without a WireGuard tunnel
	// (the kube-deploy default for cloud-init). Without it, kube-proxy
	// SNATs the request to a node-network IP and metadata-service
	// cannot recognise the caller.
	//
	// +kubebuilder:default=false
	// +optional
	PreserveClientIP bool `json:"preserveClientIP,omitempty"`
}

// CoreDHCPSpec configures the CoreDHCP DaemonSet.
type CoreDHCPSpec struct {
	// +kubebuilder:default=true
	Enabled bool `json:"enabled,omitempty"`

	// NodeSelector is used when spec.networkProbe.enabled is false.
	// When network probing is enabled this field is ignored; the operator
	// generates the selector from probe-applied node labels.
	// When probing is disabled this field is required.
	// +optional
	NodeSelector map[string]string `json:"nodeSelector,omitempty"`

	// ConfigMapRef points at a user-managed ConfigMap holding the complete
	// CoreDHCP configuration file. When set, the operator does not generate
	// a config from LeaseRanges / lease durations; it copies the referenced
	// key verbatim into the operator-managed `coredhcp-config` ConfigMap in
	// the control-plane namespace and mounts it at
	// /etc/coredhcp/config.yml. The operator continues to manage the
	// DaemonSet itself (image, resources, scheduling, mounts).
	//
	// The ConfigMap must live in the same namespace as this
	// OpenCHAMIControlPlane. Mutually exclusive with LeaseRanges,
	// UnknownLeaseDuration and KnownLeaseDuration.
	// +optional
	ConfigMapRef *CoreDHCPConfigMapRef `json:"configMapRef,omitempty"`

	// LeaseRanges defines DHCP subnet ranges to serve with the
	// operator-generated config. Ignored (and rejected by the webhook)
	// when ConfigMapRef is set.
	// +optional
	LeaseRanges []DHCPLeaseRange `json:"leaseRanges,omitempty"`

	// UnknownLeaseDuration is the lease time for addresses served from
	// LeaseRanges by the generated config. Defaults to "5m" when
	// ConfigMapRef is unset.
	// +optional
	UnknownLeaseDuration string `json:"unknownLeaseDuration,omitempty"`

	// KnownLeaseDuration is the lease_time plugin value in the generated
	// config. Defaults to "1h" when ConfigMapRef is unset.
	// +optional
	KnownLeaseDuration string `json:"knownLeaseDuration,omitempty"`

	// +optional
	Image *ImageSpec `json:"image,omitempty"`

	// +optional
	Resources *corev1.ResourceRequirements `json:"resources,omitempty"`

	// +optional
	Tolerations []corev1.Toleration `json:"tolerations,omitempty"`
}

// CoreDHCPConfigMapRef references a key in a user-managed ConfigMap that
// holds a complete CoreDHCP configuration file.
type CoreDHCPConfigMapRef struct {
	// Name of the ConfigMap, in the same namespace as the
	// OpenCHAMIControlPlane.
	// +kubebuilder:validation:Required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	Name string `json:"name"`

	// Key within the ConfigMap's data holding the CoreDHCP YAML.
	// +kubebuilder:default="config.yml"
	// +kubebuilder:validation:MaxLength=253
	// +kubebuilder:validation:Pattern=`^[-._a-zA-Z0-9]+$`
	// +optional
	Key string `json:"key,omitempty"`
}

// DefaultCoreDHCPConfigMapKey is the key read from a CoreDHCPConfigMapRef
// when none is specified.
const DefaultCoreDHCPConfigMapKey = "config.yml"

// EffectiveKey returns Key, or DefaultCoreDHCPConfigMapKey when empty.
func (r CoreDHCPConfigMapRef) EffectiveKey() string {
	if r.Key == "" {
		return DefaultCoreDHCPConfigMapKey
	}
	return r.Key
}

// MagellanSpec configures the Magellan BMC discovery CronJob.
type MagellanSpec struct {
	// +kubebuilder:default=true
	Enabled bool `json:"enabled,omitempty"`

	// NodeSelector is used when spec.networkProbe.enabled is false.
	// +optional
	NodeSelector map[string]string `json:"nodeSelector,omitempty"`

	// +kubebuilder:default="*/30 * * * *"
	Schedule string `json:"schedule,omitempty"`

	// BMCSubnet is the CIDR range to scan for BMC endpoints.
	// Required when Enabled=true (validated by admission webhook).
	// +optional
	BMCSubnet string `json:"bmcSubnet,omitempty"`

	// +kubebuilder:validation:Enum=Allow;Forbid;Replace
	// +kubebuilder:default=Forbid
	ConcurrencyPolicy batchv1.ConcurrencyPolicy `json:"concurrencyPolicy,omitempty"`

	// +optional
	Image *ImageSpec `json:"image,omitempty"`

	// +optional
	Resources *corev1.ResourceRequirements `json:"resources,omitempty"`
}

// ServicesSpec configures all operator-managed services.
type ServicesSpec struct {
	SMD             SMDSpec             `json:"smd,omitempty"`
	Tokensmith      TokensmithSpec      `json:"tokensmith,omitempty"`
	BootService     BootServiceSpec     `json:"bootService,omitempty"`
	MetadataService MetadataServiceSpec `json:"metadataService,omitempty"`
	CoreDHCP        CoreDHCPSpec        `json:"coreDHCP,omitempty"`
	Magellan        MagellanSpec        `json:"magellan,omitempty"`
}

// TLSSpec configures TLS certificate management.
type TLSSpec struct {
	// +kubebuilder:default=vault-pki-issuer
	Issuer string `json:"issuer,omitempty"`

	// SecretName defaults to "{clusterName}-gateway-tls".
	// +optional
	SecretName string `json:"secretName,omitempty"`
}

// NetworkingSpec configures the external gateway.
type NetworkingSpec struct {
	// +kubebuilder:default=envoy
	GatewayClass string `json:"gatewayClass,omitempty"`
	// Address requests a static Gateway address, for example an IP allocated
	// through Cilium LB-IPAM.
	// +optional
	Address string `json:"address,omitempty"`
	// +optional
	TLS TLSSpec `json:"tls,omitempty"`
}

// DatabaseSpec configures the CloudNativePG PostgreSQL cluster.
type DatabaseSpec struct {
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=5
	// +kubebuilder:default=3
	Instances int32 `json:"instances,omitempty"`

	// +kubebuilder:default="20Gi"
	StorageSize resource.Quantity `json:"storageSize,omitempty"`

	// +optional
	StorageClass string `json:"storageClass,omitempty"`

	// BackupEnabled enables CNPG WAL archiving to the object storage bucket.
	// +optional
	BackupEnabled bool `json:"backupEnabled,omitempty"`

	// ClientCertAuth uses a cert-manager client certificate with CN=smd and
	// PostgreSQL cert authentication instead of an SMD database password.
	// +optional
	ClientCertAuth bool `json:"clientCertAuth,omitempty"`
}

// LoggingSpec configures legendary-funicular log collection infrastructure.
// The operator provisions the S3 bucket and deploys the collector DaemonSet.
// Log schema and query patterns are defined by legendary-funicular and the
// services — not by the operator.
type LoggingSpec struct {
	// Enabled gates the funicular-collector DaemonSet. Defaults to false
	// because the upstream `ghcr.io/openchami/funicular-collector` image
	// is not yet published; deployments that flip this on must also set
	// .image to point at a working collector. When false, LogCollectorReady
	// reaches True with reason=Ready/message="logging disabled".
	// +kubebuilder:default=false
	Enabled bool `json:"enabled,omitempty"`

	// LogBucket is the S3 bucket for collected logs.
	// Defaults to "{clusterName}-logs".
	// +optional
	LogBucket string `json:"logBucket,omitempty"`

	// RetentionDays is how long Parquet objects are kept.
	// +kubebuilder:default=90
	// +optional
	RetentionDays int32 `json:"retentionDays,omitempty"`

	// FlushIntervalSeconds controls how often the collector writes Parquet.
	// +kubebuilder:default=60
	// +optional
	FlushIntervalSeconds int32 `json:"flushIntervalSeconds,omitempty"`

	// IncludeServices limits collection to named services.
	// Empty means collect from all services in the namespace.
	// +optional
	IncludeServices []string `json:"includeServices,omitempty"`

	// Image overrides the funicular-collector container image. Required in
	// practice while no public default image exists; the reconciler will
	// emit LogCollectorReady=False/Reason=ImageNotConfigured when Enabled
	// is true and Image is unset.
	// +optional
	Image *ImageSpec `json:"image,omitempty"`

	// CompactorEnabled gates the logq-compactor CronJob that converts NDJSON
	// to Parquet daily. Defaults to false. When true, requires CompactorImage
	// to be set (no default image published yet).
	// +kubebuilder:default=false
	// +optional
	CompactorEnabled bool `json:"compactorEnabled,omitempty"`

	// CompactorImage overrides the logq-compactor container image.
	// +optional
	CompactorImage *ImageSpec `json:"compactorImage,omitempty"`

	// CompactorSchedule is the cron schedule for the compactor CronJob.
	// Defaults to "0 2 * * *" (daily at 2 AM).
	// +kubebuilder:default="0 2 * * *"
	// +optional
	CompactorSchedule string `json:"compactorSchedule,omitempty"`

	// QueryEnabled gates the logq-query Deployment that provides a query
	// service for Parquet logs. Defaults to false. When true, requires
	// QueryImage to be set (no default image published yet).
	// +kubebuilder:default=false
	// +optional
	QueryEnabled bool `json:"queryEnabled,omitempty"`

	// QueryImage overrides the logq-query container image.
	// +optional
	QueryImage *ImageSpec `json:"queryImage,omitempty"`

	// QueryReplicas is the number of logq-query pods to run.
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=5
	// +kubebuilder:default=1
	// +optional
	QueryReplicas int32 `json:"queryReplicas,omitempty"`

	// QueryPort is the HTTP port the query service listens on.
	// +kubebuilder:default=8080
	// +optional
	QueryPort int32 `json:"queryPort,omitempty"`
}

// ObservabilitySpec configures observability integrations.
type ObservabilitySpec struct {
	// PrometheusOperator enables ServiceMonitor creation.
	// Requires prometheus-operator CRDs to be installed.
	// +optional
	PrometheusOperator bool `json:"prometheusOperator,omitempty"`
}

// OpenCHAMIControlPlaneSpec defines the desired state of an OpenCHAMI control plane.
type OpenCHAMIControlPlaneSpec struct {
	// ClusterName is the logical name of the HPC cluster this control plane
	// serves. Used as the suffix in per-control-plane namespaces, Vault paths,
	// and labels. Immutable after creation.
	// +kubebuilder:validation:Required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=32
	// +kubebuilder:validation:Pattern=`^[a-z][a-z0-9-]*$`
	ClusterName string `json:"clusterName"`

	// Notes is free-form CommonMark markdown describing this control plane:
	// site context, contact, deployment history, known quirks. Surfaced
	// verbatim by `ochami-admin describe` and untouched by any reconciler.
	// Purely human-facing — no field on it is parsed or validated beyond
	// the length cap.
	// +kubebuilder:validation:MaxLength=8192
	// +optional
	Notes string `json:"notes,omitempty"`

	// Domain is the external FQDN for the cluster gateway.
	// +kubebuilder:validation:Required
	Domain string `json:"domain"`

	Platform      PlatformSpec      `json:"platform"`
	NetworkProbe  NetworkProbeSpec  `json:"networkProbe,omitempty"`
	Services      ServicesSpec      `json:"services,omitempty"`
	Networking    NetworkingSpec    `json:"networking,omitempty"`
	Database      DatabaseSpec      `json:"database,omitempty"`
	Logging       LoggingSpec       `json:"logging,omitempty"`
	Observability ObservabilitySpec `json:"observability,omitempty"`
	Images        ImagesSpec        `json:"images,omitempty"`

	// StorageClass is used by every PVC the operator creates. Empty preserves
	// upstream behavior and lets Kubernetes select the cluster default.
	// +optional
	StorageClass string `json:"storageClass,omitempty"`

	// OperatorChannel controls reconcile behaviour.
	// "stable" — always reconcile.
	// "pinned" — only reconcile if PinnedVersion matches the running operator version.
	// +kubebuilder:validation:Enum=stable;pinned
	// +kubebuilder:default=stable
	OperatorChannel string `json:"operatorChannel,omitempty"`

	// PinnedVersion is the exact operator semver required when OperatorChannel=pinned.
	// +optional
	PinnedVersion string `json:"pinnedVersion,omitempty"`
}

// ServiceStatus reports runtime state for a single operator-managed service.
type ServiceStatus struct {
	Ready    bool   `json:"ready"`
	Endpoint string `json:"endpoint,omitempty"`
	Message  string `json:"message,omitempty"`
}

// NetworkProbeStatus reports which nodes currently pass each network probe.
type NetworkProbeStatus struct {
	// NodesWithProvisionAccess lists node names where the provision/PXE probe passes.
	// +optional
	NodesWithProvisionAccess []string `json:"nodesWithProvisionAccess,omitempty"`

	// NodesWithBMCAccess lists node names where the BMC probe passes.
	// +optional
	NodesWithBMCAccess []string `json:"nodesWithBMCAccess,omitempty"`

	// ProbeReady is true when the DaemonSet is running and at least one node
	// passes each configured probe type.
	ProbeReady bool `json:"probeReady"`
}

// GatewayStatus reports the operator-managed Envoy Gateway's externally
// reachable URL and the per-service paths the operator mounts on it.
//
// Populated once the Gateway resource reports Programmed=True; nil
// while the gateway is still being provisioned (or when the cluster's
// `spec.networking.gatewayClass` is unset). Clients construct a
// concrete request URL as `URL + Routes[<key>]` — e.g.
//
//	curl "$(.status.gateway.url)$(.status.gateway.routes.smd)/hsm/v2/State/Components"
//
// Services that are deployed under `externalEndpoint` are omitted from
// Routes: the operator's gateway does not proxy them, and clients
// should hit the external URL directly via `.status.services[<svc>].endpoint`.
type GatewayStatus struct {
	// URL is the canonical https:// origin clients use to reach the
	// operator-managed control plane. Hostname matches `spec.domain`;
	// scheme is always https (the operator's HTTP listener
	// 301-redirects to HTTPS unconditionally).
	URL string `json:"url"`

	// Routes maps stable canonical keys to the HTTPRoute path prefix
	// (or exact path, for the few exact-match routes tokensmith
	// mounts at the origin root). The keys are stable across operator
	// releases so consumers can rely on lookups by name.
	//
	// Currently exposed keys:
	//
	//   - smd                    → SMD HSM API base prefix
	//   - boot-service           → boot-service iPXE/bootscript base prefix
	//   - metadata-service       → cloud-init metadata (public) prefix
	//   - metadata-service-admin → cloud-init admin prefix (JWT-gated)
	//   - tokensmith-jwks        → OIDC JWKS discovery path (exact)
	//   - tokensmith-token       → RFC 8693 token-exchange path (exact)
	//
	// +optional
	Routes map[string]string `json:"routes,omitempty"`
}

// ClusterPhase is the high-level lifecycle phase of an OpenCHAMIControlPlane.
type ClusterPhase string

const (
	PhaseProvisioning ClusterPhase = "Provisioning"
	PhaseReady        ClusterPhase = "Ready"
	PhaseDegraded     ClusterPhase = "Degraded"
	PhaseDeleting     ClusterPhase = "Deleting"
	PhaseFailed       ClusterPhase = "Failed"
)

// OpenCHAMIControlPlaneStatus defines the observed state of OpenCHAMIControlPlane.
type OpenCHAMIControlPlaneStatus struct {
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`

	// +optional
	Phase ClusterPhase `json:"phase,omitempty"`

	// +listType=map
	// +listMapKey=type
	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`

	// Services reports per-service readiness and internal endpoint.
	// +optional
	Services map[string]ServiceStatus `json:"services,omitempty"`

	// Gateway reports the canonical https:// ingress URL and the
	// per-service path map clients should use to reach operator-managed
	// services. Populated once the Envoy Gateway resource reports
	// Programmed=True; nil while still provisioning.
	// +optional
	Gateway *GatewayStatus `json:"gateway,omitempty"`

	// Namespace is the Kubernetes namespace created for this cluster.
	// +optional
	Namespace string `json:"namespace,omitempty"`

	// VaultPathPrefix is the Vault KV path prefix in use.
	// +optional
	VaultPathPrefix string `json:"vaultPathPrefix,omitempty"`

	// NetworkProbe reports probe state for each node.
	// +optional
	NetworkProbe *NetworkProbeStatus `json:"networkProbe,omitempty"`

	// TopologyVersion is the SHA-256 of the current topology ConfigMap content.
	// +optional
	TopologyVersion string `json:"topologyVersion,omitempty"`

	// ManagedByVersion is the operator semver that last reconciled this cluster.
	// +optional
	ManagedByVersion string `json:"managedByVersion,omitempty"`

	// CertExpiryTime is the RFC3339 timestamp of the soonest-expiring TLS certificate.
	// +optional
	CertExpiryTime string `json:"certExpiryTime,omitempty"`

	// LogBucket is the resolved S3 bucket name for log collection.
	// +optional
	LogBucket string `json:"logBucket,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:storageversion
// +kubebuilder:subresource:status
// +kubebuilder:resource:shortName=ocp;ocps
// +kubebuilder:printcolumn:name="Cluster",type=string,JSONPath=`.spec.clusterName`
// +kubebuilder:printcolumn:name="Phase",type=string,JSONPath=`.status.phase`
// +kubebuilder:printcolumn:name="Domain",type=string,JSONPath=`.spec.domain`
// +kubebuilder:printcolumn:name="URL",type=string,JSONPath=`.status.gateway.url`
// +kubebuilder:printcolumn:name="Operator",type=string,JSONPath=`.status.managedByVersion`
// +kubebuilder:printcolumn:name="CertExpiry",type=string,JSONPath=`.status.certExpiryTime`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`
// +kubebuilder:printcolumn:name="Ready",type=string,JSONPath=`.status.conditions[?(@.type=='Ready')].status`

// OpenCHAMIControlPlane is the Schema for the openchamicontrolplanes API.
type OpenCHAMIControlPlane struct {
	metav1.TypeMeta `json:",inline"`

	// +optional
	metav1.ObjectMeta `json:"metadata,omitempty"`

	// +required
	Spec OpenCHAMIControlPlaneSpec `json:"spec"`

	// +optional
	Status OpenCHAMIControlPlaneStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// OpenCHAMIControlPlaneList contains a list of OpenCHAMIControlPlane.
type OpenCHAMIControlPlaneList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []OpenCHAMIControlPlane `json:"items"`
}
