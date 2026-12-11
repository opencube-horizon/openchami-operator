// Copyright © 2026 OpenCHAMI a Series of LF Projects, LLC
//
// SPDX-License-Identifier: MIT

package v1alpha1

import (
	"context"
	"maps"
	"os"
	"strings"
	"testing"

	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/yaml"
)

const probeValidationHost = "host"

// Shared test constants extracted to keep goconst happy.
const (
	wTestVaultHTTPS = "https://vault.test:8200"
	wTestS3         = "https://s3.test:9000"
	wTestNodeKey    = "node-role"
	wTestProvision  = "10.0.0.0/24"
	wTestBMC        = "10.1.0.0/24"

	// testTagV1 is the throwaway tag the image-pinning webhook tests use
	// in their fixtures. Extracted as a constant because the same value
	// recurs across negative + positive test cases and the linter
	// (rightly) flags the duplication.
	testTagV1 = "v1.0.0"
)

func newWebhookScheme(t *testing.T) *runtime.Scheme {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := AddToScheme(scheme); err != nil {
		t.Fatalf("adding scheme: %v", err)
	}
	return scheme
}

func TestValidateProbeTargets_CreateAndUpdate(t *testing.T) {
	for _, tc := range []struct {
		name   string
		target NetworkProbeTarget
		valid  bool
	}{
		{"subnet only", NetworkProbeTarget{Subnet: wTestProvision}, true},
		{"optional TCP", NetworkProbeTarget{Subnet: wTestProvision, ValidateHost: probeValidationHost, ValidatePort: 443}, true},
		{"malformed subnet", NetworkProbeTarget{Subnet: "bad-cidr"}, false},
		{"default subnet", NetworkProbeTarget{Subnet: "0.0.0.0/0"}, false},
		{"default IPv6 subnet", NetworkProbeTarget{Subnet: "::/0"}, false},
		{"host only", NetworkProbeTarget{Subnet: wTestProvision, ValidateHost: probeValidationHost}, false},
		{"port only", NetworkProbeTarget{Subnet: wTestProvision, ValidatePort: 443}, false},
		{"bad port", NetworkProbeTarget{Subnet: wTestProvision, ValidateHost: probeValidationHost, ValidatePort: 65536}, false},
		{"bad duration", NetworkProbeTarget{Subnet: wTestProvision, ValidateTimeout: "later"}, false},
		{"zero duration", NetworkProbeTarget{Subnet: wTestProvision, ValidateTimeout: "0s"}, false},
	} {
		for _, kind := range []string{"provisionNetwork", "bmcNetwork"} {
			t.Run(tc.name+"/"+kind, func(t *testing.T) {
				w := newWebhook(t)
				old := newFixtureCluster("alpha")
				candidate := old.DeepCopy()
				if kind == "provisionNetwork" {
					candidate.Spec.NetworkProbe.ProvisionNetwork = &tc.target
				} else {
					candidate.Spec.NetworkProbe.BMCNetwork = &tc.target
				}
				_, createErr := w.ValidateCreate(context.Background(), candidate)
				_, updateErr := w.ValidateUpdate(context.Background(), old, candidate)
				for _, err := range []error{createErr, updateErr} {
					if (err == nil) != tc.valid {
						t.Fatalf("valid=%v, err=%v", tc.valid, err)
					}
					if !tc.valid {
						expectInvalid(t, err, kind)
					}
				}
			})
		}
	}
}

func TestValidateProbeIntervalAndDisabledTargets(t *testing.T) {
	w := newWebhook(t)
	for _, seconds := range []int32{-1, 0, 30} {
		candidate := newFixtureCluster("alpha")
		candidate.Spec.NetworkProbe.IntervalSeconds = seconds
		_, err := w.ValidateCreate(context.Background(), candidate)
		if (err == nil) != (seconds > 0) {
			t.Fatalf("interval=%d, err=%v", seconds, err)
		}
	}
	candidate := newFixtureCluster("alpha")
	candidate.Spec.NetworkProbe.Enabled = false
	candidate.Spec.NetworkProbe.ProvisionNetwork = &NetworkProbeTarget{Subnet: "ignored-while-disabled"}
	candidate.Spec.Services.CoreDHCP.NodeSelector = map[string]string{"cluster": "alpha"}
	if _, err := w.ValidateCreate(context.Background(), candidate); err != nil {
		t.Fatal(err)
	}
}

// newFixtureCluster returns a minimally-valid OpenCHAMIControlPlane suitable for
// validation tests. It uses networkProbe.enabled=true so DHCP/Magellan
// nodeSelector requirements don't apply. Tests can override fields freely.
func newFixtureCluster(name string) *OpenCHAMIControlPlane {
	return &OpenCHAMIControlPlane{
		ObjectMeta: metav1.ObjectMeta{
			Name:      name,
			Namespace: "default",
			UID:       types.UID(name + "-uid"),
		},
		Spec: OpenCHAMIControlPlaneSpec{
			ClusterName: name,
			Domain:      name + ".test.local",
			Platform: PlatformSpec{
				Vault: VaultSpec{
					Address:    wTestVaultHTTPS,
					AuthMethod: VaultAuthMethodKubernetes,
				},
				ObjectStorage: ObjectStorageSpec{Endpoint: wTestS3},
			},
			Services: ServicesSpec{
				Tokensmith: TokensmithSpec{OIDCProvider: "vault"},
				CoreDHCP: CoreDHCPSpec{
					Enabled: true,
					LeaseRanges: []DHCPLeaseRange{{
						Subnet: wTestProvision, Start: "10.0.0.100", End: "10.0.0.200",
					}},
				},
				Magellan: MagellanSpec{Enabled: true},
			},
			NetworkProbe: NetworkProbeSpec{
				Enabled:          true,
				IntervalSeconds:  300,
				ProvisionNetwork: &NetworkProbeTarget{Subnet: wTestProvision},
				BMCNetwork:       &NetworkProbeTarget{Subnet: wTestBMC},
			},
		},
	}
}

func newWebhook(t *testing.T, existing ...client.Object) *OpenCHAMIControlPlaneWebhook {
	t.Helper()
	scheme := newWebhookScheme(t)
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(existing...).Build()
	return &OpenCHAMIControlPlaneWebhook{Client: c}
}

// ---------- Defaulting ---------------------------------------------------

func TestDefault_AppliesAllDerivedDefaults(t *testing.T) {
	w := &OpenCHAMIControlPlaneWebhook{}
	c := &OpenCHAMIControlPlane{
		Spec: OpenCHAMIControlPlaneSpec{
			ClusterName: "alpha",
			Platform:    PlatformSpec{ObjectStorage: ObjectStorageSpec{Endpoint: wTestS3}},
		},
	}
	if err := w.Default(context.Background(), c); err != nil {
		t.Fatalf("Default: %v", err)
	}

	checks := map[string]string{
		"objectStorage.bucket": c.Spec.Platform.ObjectStorage.Bucket,
		"logging.logBucket":    c.Spec.Logging.LogBucket,
		"tls.secretName":       c.Spec.Networking.TLS.SecretName,
		"networking.gwClass":   c.Spec.Networking.GatewayClass,
		"tls.issuer":           c.Spec.Networking.TLS.Issuer,
		"coreDHCP.unknown":     c.Spec.Services.CoreDHCP.UnknownLeaseDuration,
		"coreDHCP.known":       c.Spec.Services.CoreDHCP.KnownLeaseDuration,
		"magellan.schedule":    c.Spec.Services.Magellan.Schedule,
	}
	for label, got := range checks {
		if got == "" {
			t.Errorf("%s: expected non-empty default, got empty", label)
		}
	}

	if c.Spec.Platform.ObjectStorage.Bucket != "alpha-boot-images" {
		t.Errorf("bucket = %q, want alpha-boot-images", c.Spec.Platform.ObjectStorage.Bucket)
	}
	if c.Spec.Logging.LogBucket != "alpha-logs" {
		t.Errorf("logBucket = %q, want alpha-logs", c.Spec.Logging.LogBucket)
	}
	if c.Spec.Networking.TLS.SecretName != "alpha-gateway-tls" {
		t.Errorf("secretName = %q, want alpha-gateway-tls", c.Spec.Networking.TLS.SecretName)
	}
	if c.Spec.Database.Instances != 3 {
		t.Errorf("database.instances = %d, want 3", c.Spec.Database.Instances)
	}
	if c.Spec.NetworkProbe.IntervalSeconds != 300 {
		t.Errorf("intervalSeconds = %d, want 300", c.Spec.NetworkProbe.IntervalSeconds)
	}
	if c.Spec.Logging.RetentionDays != 90 {
		t.Errorf("retentionDays = %d, want 90", c.Spec.Logging.RetentionDays)
	}
	if c.Spec.Logging.FlushIntervalSeconds != 60 {
		t.Errorf("flushIntervalSeconds = %d, want 60", c.Spec.Logging.FlushIntervalSeconds)
	}
	if c.Spec.Services.SMD.Replicas != 2 {
		t.Errorf("smd.replicas = %d, want 2", c.Spec.Services.SMD.Replicas)
	}
	if c.Spec.Services.Tokensmith.Replicas != 1 {
		t.Errorf("tokensmith.replicas = %d, want 1", c.Spec.Services.Tokensmith.Replicas)
	}
	if got := c.Spec.Services.Tokensmith.CLIOIDC.RedirectURIs; len(got) != 1 || got[0] != DefaultTokensmithCLIRedirectURI {
		t.Errorf("tokensmith.cliOIDC.redirectURIs = %v, want [%q]", got, DefaultTokensmithCLIRedirectURI)
	}
	if got := c.Spec.Services.Tokensmith.CLIOIDC.Assignments; len(got) != 1 || got[0] != DefaultTokensmithCLIAssignment {
		t.Errorf("tokensmith.cliOIDC.assignments = %v, want [%q]", got, DefaultTokensmithCLIAssignment)
	}
	if c.Spec.Services.BootService.Replicas != 1 {
		t.Errorf("bootService.replicas = %d, want 1", c.Spec.Services.BootService.Replicas)
	}
	if c.Spec.Services.MetadataService.Replicas != 2 {
		t.Errorf("metadataService.replicas = %d, want 2", c.Spec.Services.MetadataService.Replicas)
	}
	if c.Spec.Services.Magellan.ConcurrencyPolicy != batchv1.ForbidConcurrent {
		t.Errorf("magellan.concurrencyPolicy = %q, want Forbid", c.Spec.Services.Magellan.ConcurrencyPolicy)
	}
}

func TestValidateCreate_accepts_optional_platform_modes(t *testing.T) {
	// Given
	candidate := newFixtureCluster("alpha")
	candidate.Spec.Platform = PlatformSpec{}
	candidate.Spec.Services.Tokensmith.OIDCProvider = "external"
	candidate.Spec.Services.Tokensmith.OIDCIssuerURL = "https://idp.example.test"

	// When
	_, err := newWebhook(t).ValidateCreate(context.Background(), candidate)

	// Then
	if err != nil {
		t.Fatalf("ValidateCreate: %v", err)
	}
}

func TestValidateCreate_requires_direct_S3_credentials_without_Vault(t *testing.T) {
	// Given
	candidate := newFixtureCluster("alpha")
	candidate.Spec.Platform.Vault = VaultSpec{}
	candidate.Spec.Platform.ObjectStorage.CredentialsSecretRef = nil

	// When
	_, err := newWebhook(t).ValidateCreate(context.Background(), candidate)

	// Then
	expectInvalid(t, err, "credentialsSecretRef")
}

func TestValidateCreate_rejects_multiple_boot_service_replicas(t *testing.T) {
	// Given
	candidate := newFixtureCluster("alpha")
	candidate.Spec.Services.BootService.Replicas = 2

	// When
	_, err := newWebhook(t).ValidateCreate(context.Background(), candidate)

	// Then
	expectInvalid(t, err, "bootService.replicas")
}

func TestValidateCreate_accepts_OpenCUBE_fixture(t *testing.T) {
	// Given
	data, err := os.ReadFile("../../test/fixtures/opencube-controlplane.yaml")
	if err != nil {
		t.Fatalf("reading fixture: %v", err)
	}
	var candidate OpenCHAMIControlPlane
	if err := yaml.Unmarshal(data, &candidate); err != nil {
		t.Fatalf("decoding fixture: %v", err)
	}
	w := newWebhook(t)
	if err := w.Default(context.Background(), &candidate); err != nil {
		t.Fatalf("defaulting fixture: %v", err)
	}

	// When
	_, err = w.ValidateCreate(context.Background(), &candidate)

	// Then
	if err != nil {
		t.Fatalf("ValidateCreate: %v", err)
	}
}

func TestDefault_PreservesUserValues(t *testing.T) {
	w := &OpenCHAMIControlPlaneWebhook{}
	c := &OpenCHAMIControlPlane{
		Spec: OpenCHAMIControlPlaneSpec{
			ClusterName: "beta",
			Platform: PlatformSpec{
				ObjectStorage: ObjectStorageSpec{Bucket: "user-bucket"},
			},
			Logging: LoggingSpec{
				LogBucket:            "user-logs",
				RetentionDays:        7,
				FlushIntervalSeconds: 5,
			},
			Networking: NetworkingSpec{
				GatewayClass: "custom-gw",
				TLS: TLSSpec{
					Issuer:     "custom-issuer",
					SecretName: "custom-tls",
				},
			},
			Database: DatabaseSpec{Instances: 1},
			Services: ServicesSpec{
				SMD: SMDSpec{ServiceDefaults: ServiceDefaults{Replicas: 5}},
				Tokensmith: TokensmithSpec{CLIOIDC: CLIOIDCConfig{
					RedirectURIs: []string{"https://cli.example.test/callback"},
					Assignments:  []string{"operators"},
				}},
				CoreDHCP: CoreDHCPSpec{
					UnknownLeaseDuration: "30m",
					KnownLeaseDuration:   "12h",
				},
				Magellan: MagellanSpec{
					Schedule:          "0 * * * *",
					ConcurrencyPolicy: batchv1.AllowConcurrent,
				},
			},
		},
	}
	if err := w.Default(context.Background(), c); err != nil {
		t.Fatalf("Default: %v", err)
	}
	if c.Spec.Platform.ObjectStorage.Bucket != "user-bucket" {
		t.Errorf("bucket overwritten: %q", c.Spec.Platform.ObjectStorage.Bucket)
	}
	if c.Spec.Logging.LogBucket != "user-logs" {
		t.Errorf("logBucket overwritten: %q", c.Spec.Logging.LogBucket)
	}
	if c.Spec.Networking.GatewayClass != "custom-gw" {
		t.Errorf("gatewayClass overwritten: %q", c.Spec.Networking.GatewayClass)
	}
	if c.Spec.Networking.TLS.SecretName != "custom-tls" {
		t.Errorf("secretName overwritten: %q", c.Spec.Networking.TLS.SecretName)
	}
	if c.Spec.Database.Instances != 1 {
		t.Errorf("database.instances overwritten: %d", c.Spec.Database.Instances)
	}
	if c.Spec.Services.SMD.Replicas != 5 {
		t.Errorf("smd.replicas overwritten: %d", c.Spec.Services.SMD.Replicas)
	}
	if got := c.Spec.Services.Tokensmith.CLIOIDC.RedirectURIs; len(got) != 1 || got[0] != "https://cli.example.test/callback" {
		t.Errorf("tokensmith.cliOIDC.redirectURIs overwritten: %v", got)
	}
	if got := c.Spec.Services.Tokensmith.CLIOIDC.Assignments; len(got) != 1 || got[0] != "operators" {
		t.Errorf("tokensmith.cliOIDC.assignments overwritten: %v", got)
	}
	if c.Spec.Services.Magellan.ConcurrencyPolicy != batchv1.AllowConcurrent {
		t.Errorf("concurrencyPolicy overwritten: %q", c.Spec.Services.Magellan.ConcurrencyPolicy)
	}
	if c.Spec.Logging.RetentionDays != 7 {
		t.Errorf("retentionDays overwritten: %d", c.Spec.Logging.RetentionDays)
	}
}

// ---------- Validation ---------------------------------------------------

// expectInvalid asserts the error is an apierrors.Invalid containing
// the substring on at least one field.
func expectInvalid(t *testing.T, err error, fieldSubstr string) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected error containing %q, got nil", fieldSubstr)
	}
	statusErr, ok := err.(*apierrors.StatusError)
	if !ok {
		t.Fatalf("expected *apierrors.StatusError, got %T: %v", err, err)
	}
	if statusErr.ErrStatus.Details == nil {
		t.Fatalf("expected Details on status error, got nil; err=%v", err)
	}
	for _, c := range statusErr.ErrStatus.Details.Causes {
		if strings.Contains(c.Field, fieldSubstr) {
			return
		}
	}
	t.Fatalf("no cause matched field substring %q; causes=%+v", fieldSubstr, statusErr.ErrStatus.Details.Causes)
}

func TestValidateCreate_VaultAddressMustBeHTTPS(t *testing.T) {
	w := newWebhook(t)
	c := newFixtureCluster("a")
	c.Spec.Platform.Vault.Address = "http://vault.test:8200"
	if _, err := w.ValidateCreate(context.Background(), c); err == nil {
		t.Fatal("expected error for non-https vault address")
	} else {
		expectInvalid(t, err, "vault.address")
	}
}

// TestValidateCreate_VaultAddressAllowsLoopbackHTTP locks in the dev-mode
// exemption: http://localhost / 127.0.0.1 / ::1 are accepted because Vault
// dev-mode runs without TLS. Production endpoints (any non-loopback host)
// still require https://.
func TestValidateCreate_VaultAddressAllowsLoopbackHTTP(t *testing.T) {
	for _, addr := range []string{
		"http://localhost:8200",
		"http://127.0.0.1:8200",
		"http://[::1]:8200",
	} {
		t.Run(addr, func(t *testing.T) {
			w := newWebhook(t)
			c := newFixtureCluster("a")
			c.Spec.Platform.Vault.Address = addr
			if _, err := w.ValidateCreate(context.Background(), c); err != nil {
				t.Fatalf("expected loopback http:// vault address %q to be accepted, got %v", addr, err)
			}
		})
	}
}

// TestValidateCreate_VaultAddressAllowsClusterInternalHTTP locks in
// the broadened carveout: dev-mode Vault on a Kubernetes Service DNS
// name, a single-label hostname (the dev shakedown harness's
// `openchami-vault-dev`), or an RFC1918 / link-local IP is permitted
// over http:// because none of those resolve outside the cluster, so
// no trust boundary is crossed.
func TestValidateCreate_VaultAddressAllowsClusterInternalHTTP(t *testing.T) {
	for _, addr := range []string{
		"http://vault.openchami-system.svc:8200",               // .svc form
		"http://vault.openchami-system.svc.cluster.local:8200", // canonical
		"http://openchami-vault-dev:8200",                      // single-label
		"http://vault-prod:8200",                               // single-label (still in-cluster)
		"http://10.0.0.5:8200",                                 // RFC1918 10/8
		"http://172.16.0.5:8200",                               // RFC1918 172.16/12
		"http://192.168.1.5:8200",                              // RFC1918 192.168/16
		"http://169.254.1.5:8200",                              // IPv4 link-local
		"http://[fd12:3456::1]:8200",                           // IPv6 ULA
		"http://[fe80::1]:8200",                                // IPv6 link-local
	} {
		t.Run(addr, func(t *testing.T) {
			w := newWebhook(t)
			c := newFixtureCluster("a")
			c.Spec.Platform.Vault.Address = addr
			if _, err := w.ValidateCreate(context.Background(), c); err != nil {
				t.Fatalf("expected cluster-internal http:// vault address %q to be accepted, got %v", addr, err)
			}
		})
	}
}

// TestValidateCreate_VaultAddressRejectsPublicHTTP keeps the strict
// rule for publicly-routable hosts. Without this, the carveout could
// drift into a generic "any http://" allow-list and a production
// deployment could ship traffic in plaintext by accident.
func TestValidateCreate_VaultAddressRejectsPublicHTTP(t *testing.T) {
	for _, addr := range []string{
		"http://vault.example.com:8200",
		"http://vault.openchami.org:8200",
		"http://8.8.8.8:8200",       // public IPv4
		"http://[2001:db8::1]:8200", // public IPv6 (documentation range, but isPrivate=false)
	} {
		t.Run(addr, func(t *testing.T) {
			w := newWebhook(t)
			c := newFixtureCluster("a")
			c.Spec.Platform.Vault.Address = addr
			_, err := w.ValidateCreate(context.Background(), c)
			expectInvalid(t, err, "vault.address")
		})
	}
}

// TestValidateCreate_VaultOIDCIssuerAcceptsValid asserts that well-formed
// scheme://host[:port] issuers are accepted: https for any host, and a bare
// trailing slash treated as "no path".
func TestValidateCreate_VaultOIDCIssuerAcceptsValid(t *testing.T) {
	for _, issuer := range []string{
		"https://vault.example.org",
		"https://vault.example.org:8200",
		"https://vault.example.org/", // trailing slash == no path
	} {
		t.Run(issuer, func(t *testing.T) {
			w := newWebhook(t)
			c := newFixtureCluster("a")
			c.Spec.Platform.Vault.OIDCIssuer = issuer
			if _, err := w.ValidateCreate(context.Background(), c); err != nil {
				t.Fatalf("expected oidcIssuer %q to be accepted, got %v", issuer, err)
			}
		})
	}
}

// TestValidateCreate_VaultOIDCIssuerAcceptsInternalHTTP asserts that plain http
// is accepted for provably-internal hosts (dev configurations); the issuer
// never crosses a trust boundary there. Note single-label hostnames are NOT
// accepted here (see RejectsSingleLabelHTTP) — only for the dial address.
func TestValidateCreate_VaultOIDCIssuerAcceptsInternalHTTP(t *testing.T) {
	for _, issuer := range []string{
		"http://127.0.0.1:8200",
		"http://vault.vault.svc:8200",
		"http://vault.vault.svc.cluster.local:8200",
		"http://10.0.0.5:8200", // RFC1918
	} {
		t.Run(issuer, func(t *testing.T) {
			w := newWebhook(t)
			c := newFixtureCluster("a")
			c.Spec.Platform.Vault.OIDCIssuer = issuer
			if _, err := w.ValidateCreate(context.Background(), c); err != nil {
				t.Fatalf("expected internal http oidcIssuer %q to be accepted, got %v", issuer, err)
			}
		})
	}
}

// TestValidateCreate_VaultOIDCIssuerRejectsPublicHTTP asserts that plain http to
// a publicly-routable host is rejected: the canonical issuer is client-facing
// (discovery/JWKS/token), so public issuers must use https, just like the dial
// address.
func TestValidateCreate_VaultOIDCIssuerRejectsPublicHTTP(t *testing.T) {
	for _, issuer := range []string{
		"http://vault.example.org",
		"http://8.8.8.8:8200",
	} {
		t.Run(issuer, func(t *testing.T) {
			w := newWebhook(t)
			c := newFixtureCluster("a")
			c.Spec.Platform.Vault.OIDCIssuer = issuer
			_, err := w.ValidateCreate(context.Background(), c)
			expectInvalid(t, err, "vault.oidcIssuer")
		})
	}
}

// TestValidateCreate_VaultOIDCIssuerRejectsSingleLabelHTTP pins the deliberate
// difference from the dial address: a bare single-label host is a dev
// convenience for the Vault dial address but is NOT accepted as a plaintext
// canonical issuer, because a single-label name is not provably cluster-local
// (a DNS search domain could make it site-wide reachable). https must be used.
func TestValidateCreate_VaultOIDCIssuerRejectsSingleLabelHTTP(t *testing.T) {
	for _, issuer := range []string{
		"http://vault:8200",
		"http://openchami-vault-dev:8200",
	} {
		t.Run(issuer, func(t *testing.T) {
			w := newWebhook(t)
			c := newFixtureCluster("a")
			c.Spec.Platform.Vault.OIDCIssuer = issuer
			_, err := w.ValidateCreate(context.Background(), c)
			expectInvalid(t, err, "vault.oidcIssuer")
		})
	}
}

// TestValidateCreate_VaultOIDCIssuerRejectsInvalid asserts that issuers with
// userinfo, a path/query/fragment, a missing scheme/host, or a non-http(s)
// scheme are rejected rather than silently normalized. Anything accepted here
// must pass through VaultOIDCIssuerBase() unchanged (a typo pins shared Vault
// state for every control plane).
func TestValidateCreate_VaultOIDCIssuerRejectsInvalid(t *testing.T) {
	for _, issuer := range []string{
		"https://vault.example.org/foo",           // path
		"https://vault.example.org/v1/identity",   // path
		"https://vault.example.org?foo=bar",       // query
		"https://vault.example.org#foo",           // fragment
		"https://user@vault.example.org",          // userinfo
		"https://user:password@vault.example.org", // userinfo
		"https://:8200",                           // no host
		"not-a-url",                               // no scheme/host
		"vault.example.org",                       // no scheme
		"https://",                                // no host
		"ftp://vault.example.org",                 // bad scheme
	} {
		t.Run(issuer, func(t *testing.T) {
			w := newWebhook(t)
			c := newFixtureCluster("a")
			c.Spec.Platform.Vault.OIDCIssuer = issuer
			_, err := w.ValidateCreate(context.Background(), c)
			expectInvalid(t, err, "vault.oidcIssuer")
		})
	}
}

// TestValidateCreate_NodeSelectorKeyDiscriminator pins the post-fix
// behaviour: the canonical convention is keys like
// `openchami.org/<clusterName>-<probe>-network-ready`, so the validator
// must accept selectors that carry the cluster name in the *key* with the
// usual literal `"true"` value. Pre-fix this rejected with
// "must contain the clusterName" because the check only inspected values.
func TestValidateCreate_NodeSelectorKeyDiscriminator(t *testing.T) {
	w := newWebhook(t)
	c := newFixtureCluster("alpha")
	c.Spec.NetworkProbe.Enabled = false
	c.Spec.NetworkProbe.ProvisionNetwork = nil
	c.Spec.NetworkProbe.BMCNetwork = nil
	c.Spec.Services.CoreDHCP.NodeSelector = map[string]string{
		"openchami.org/alpha-provision-network-ready": "true",
	}
	if _, err := w.ValidateCreate(context.Background(), c); err != nil {
		t.Fatalf("expected key-based clusterName discriminator to be accepted, got %v", err)
	}
}

func TestValidateCreate_AppRoleRequiresSecretRef(t *testing.T) {
	w := newWebhook(t)
	c := newFixtureCluster("a")
	c.Spec.Platform.Vault.AuthMethod = VaultAuthMethodAppRole
	c.Spec.Platform.Vault.AppRoleSecretRef = nil
	_, err := w.ValidateCreate(context.Background(), c)
	expectInvalid(t, err, "appRoleSecretRef")
}

func TestValidateCreate_TokensmithExternalRequiresIssuer(t *testing.T) {
	w := newWebhook(t)
	c := newFixtureCluster("a")
	c.Spec.Services.Tokensmith.OIDCProvider = "external"
	c.Spec.Services.Tokensmith.OIDCIssuerURL = ""
	_, err := w.ValidateCreate(context.Background(), c)
	expectInvalid(t, err, "oidcIssuerURL")
}

func TestValidateCreate_TokensmithCLIOIDCRejectsInvalidValues(t *testing.T) {
	tests := []struct {
		name      string
		redirects []string
		assign    []string
		wantField string
	}{
		{
			name:      "redirect URI must be absolute HTTP URL",
			redirects: []string{"localhost:8250/callback"},
			assign:    []string{"allow_all"},
			wantField: "cliOIDC.redirectURIs",
		},
		{
			name:      "assignment must not be blank",
			redirects: []string{DefaultTokensmithCLIRedirectURI},
			assign:    []string{" "},
			wantField: "cliOIDC.assignments",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			w := newWebhook(t)
			c := newFixtureCluster("a")
			c.Spec.Services.Tokensmith.CLIOIDC = CLIOIDCConfig{
				RedirectURIs: test.redirects,
				Assignments:  test.assign,
			}

			_, err := w.ValidateCreate(context.Background(), c)
			expectInvalid(t, err, test.wantField)
		})
	}
}

func TestValidateCreate_ImagesPinnedRequiresMatchingEntries(t *testing.T) {
	w := newWebhook(t)
	c := newFixtureCluster("a")
	c.Spec.Services.SMD.Enabled = true
	c.Spec.Services.Tokensmith.Enabled = true
	c.Spec.Services.BootService.Enabled = false
	c.Spec.Images.Stream = ImageStreamPinned
	// Tokensmith intentionally missing — webhook must surface it.
	c.Spec.Images.Pinned = map[string]string{
		pinKeySMD: testTagV1,
	}
	_, err := w.ValidateCreate(context.Background(), c)
	expectInvalid(t, err, "images.pinned")
	// Error message should name the missing service so the user knows
	// exactly what to add — not just "something is missing".
	if err == nil || !strings.Contains(err.Error(), pinKeyTokensmith) {
		t.Errorf("expected error to name tokensmith, got: %v", err)
	}
}

func TestValidateCreate_ImagesPinnedAcceptsCompleteMap(t *testing.T) {
	w := newWebhook(t)
	c := newFixtureCluster("a")
	// Fixture has CoreDHCP+Magellan enabled and networkProbe enabled
	// (no nodeSelector needed). Enable SMD/Tokensmith/Boot/Metadata so
	// the pinned-map check has to find them all.
	c.Spec.Services.SMD.Enabled = true
	c.Spec.Services.Tokensmith.Enabled = true
	c.Spec.Services.BootService.Enabled = true
	c.Spec.Services.MetadataService.Enabled = true
	c.Spec.Images.Stream = ImageStreamPinned
	c.Spec.Images.Pinned = map[string]string{
		pinKeySMD:             testTagV1,
		pinKeyTokensmith:      "v0.4.0",
		pinKeyBootService:     "v0.3.0",
		pinKeyMetadataService: "v0.5.0",
		pinKeyCoreDHCP:        "v0.1.0",
		pinKeyMagellan:        "v0.2.0",
		pinKeyNetworkProbe:    testTagV1,
	}
	if _, err := w.ValidateCreate(context.Background(), c); err != nil {
		t.Errorf("expected complete pinned map to validate, got: %v", err)
	}
}

func TestValidateCreate_ImagesReleaseStreamIgnoresPinned(t *testing.T) {
	w := newWebhook(t)
	c := newFixtureCluster("a")
	c.Spec.Images.Stream = ImageStreamRelease
	// Pinned omitted on purpose — must NOT trigger the validation.
	if _, err := w.ValidateCreate(context.Background(), c); err != nil {
		t.Errorf("release stream should not require pinned map, got: %v", err)
	}
}

func TestValidateCreate_DuplicateClusterName(t *testing.T) {
	existing1 := newFixtureCluster("alpha")
	existing1.Name = "first"
	existing1.UID = "first-uid"
	existing2 := newFixtureCluster("beta")
	existing2.Name = "second"
	existing2.UID = "second-uid"

	w := newWebhook(t, existing1, existing2)

	candidate := newFixtureCluster("alpha")
	candidate.Name = "third"
	candidate.UID = "third-uid"
	_, err := w.ValidateCreate(context.Background(), candidate)
	expectInvalid(t, err, "clusterName")
}

func TestValidateCreate_ProbeOff_RequiresNodeSelector(t *testing.T) {
	w := newWebhook(t)
	c := newFixtureCluster("a")
	c.Spec.NetworkProbe.Enabled = false
	c.Spec.NetworkProbe.ProvisionNetwork = nil
	c.Spec.NetworkProbe.BMCNetwork = nil
	c.Spec.Services.CoreDHCP.NodeSelector = nil
	_, err := w.ValidateCreate(context.Background(), c)
	expectInvalid(t, err, "coreDHCP.nodeSelector")
}

func TestValidateCreate_ProbeOff_NodeSelectorWithoutDiscriminator(t *testing.T) {
	w := newWebhook(t)
	c := newFixtureCluster("alpha")
	c.Spec.NetworkProbe.Enabled = false
	c.Spec.NetworkProbe.ProvisionNetwork = nil
	c.Spec.NetworkProbe.BMCNetwork = nil
	// value does not contain "alpha"
	c.Spec.Services.CoreDHCP.NodeSelector = map[string]string{wTestNodeKey: "dhcp"}
	_, err := w.ValidateCreate(context.Background(), c)
	expectInvalid(t, err, "coreDHCP.nodeSelector")
}

func TestValidateCreate_ProbeOff_DuplicateNodeSelector(t *testing.T) {
	selector := map[string]string{wTestNodeKey: "alpha-dhcp"}

	existing := newFixtureCluster("first")
	existing.Spec.ClusterName = "first"
	existing.Spec.NetworkProbe.Enabled = false
	existing.Spec.NetworkProbe.ProvisionNetwork = nil
	existing.Spec.NetworkProbe.BMCNetwork = nil
	existing.Spec.Services.CoreDHCP.NodeSelector = copySelector(selector)

	w := newWebhook(t, existing)

	candidate := newFixtureCluster("alpha")
	candidate.Spec.NetworkProbe.Enabled = false
	candidate.Spec.NetworkProbe.ProvisionNetwork = nil
	candidate.Spec.NetworkProbe.BMCNetwork = nil
	candidate.Spec.Services.CoreDHCP.NodeSelector = copySelector(selector)

	_, err := w.ValidateCreate(context.Background(), candidate)
	expectInvalid(t, err, "coreDHCP.nodeSelector")
}

func TestValidateCreate_ProbeOn_DHCPRequiresProvisionNetwork(t *testing.T) {
	w := newWebhook(t)
	c := newFixtureCluster("a")
	c.Spec.Services.CoreDHCP.Enabled = true
	c.Spec.NetworkProbe.ProvisionNetwork = nil
	_, err := w.ValidateCreate(context.Background(), c)
	expectInvalid(t, err, "provisionNetwork")
}

func TestValidateCreate_ProbeOn_MagellanRequiresBMCNetwork(t *testing.T) {
	w := newWebhook(t)
	c := newFixtureCluster("a")
	c.Spec.Services.Magellan.Enabled = true
	c.Spec.NetworkProbe.BMCNetwork = nil
	_, err := w.ValidateCreate(context.Background(), c)
	expectInvalid(t, err, "bmcNetwork")
}

func TestValidateCreate_ProbeOn_NodeSelectorEmitsWarning(t *testing.T) {
	w := newWebhook(t)
	c := newFixtureCluster("a")
	c.Spec.Services.CoreDHCP.NodeSelector = map[string]string{wTestNodeKey: "dhcp"}
	warnings, err := w.ValidateCreate(context.Background(), c)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(warnings) == 0 {
		t.Fatal("expected at least one warning")
	}
	found := false
	for _, w := range warnings {
		if strings.Contains(w, "ignored") {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("expected an 'ignored' warning, got %v", warnings)
	}
}

func TestValidateUpdate_ImmutableClusterName(t *testing.T) {
	w := newWebhook(t)
	oldObj := newFixtureCluster("alpha")
	newObj := newFixtureCluster("alpha")
	newObj.Spec.ClusterName = "beta"
	_, err := w.ValidateUpdate(context.Background(), oldObj, newObj)
	expectInvalid(t, err, "clusterName")
}

func TestValidateCreate_HappyPath_ProbeOn(t *testing.T) {
	w := newWebhook(t)
	c := newFixtureCluster("alpha")
	warnings, err := w.ValidateCreate(context.Background(), c)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(warnings) != 0 {
		t.Errorf("expected no warnings, got %v", warnings)
	}
}

func TestValidateCreate_HappyPath_ProbeOff(t *testing.T) {
	w := newWebhook(t)
	c := newFixtureCluster("alpha")
	c.Spec.NetworkProbe.Enabled = false
	c.Spec.NetworkProbe.ProvisionNetwork = nil
	c.Spec.NetworkProbe.BMCNetwork = nil
	c.Spec.Services.CoreDHCP.NodeSelector = map[string]string{
		wTestNodeKey: "alpha-dhcp",
	}
	warnings, err := w.ValidateCreate(context.Background(), c)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(warnings) != 0 {
		t.Errorf("expected no warnings, got %v", warnings)
	}
}

func TestValidateDelete_AlwaysAllowed(t *testing.T) {
	w := newWebhook(t)
	c := newFixtureCluster("alpha")
	warnings, err := w.ValidateDelete(context.Background(), c)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if warnings != nil {
		t.Errorf("expected nil warnings, got %v", warnings)
	}
}

// copySelector defends against fake-client / spec map aliasing in tests.
func copySelector(in map[string]string) map[string]string {
	out := make(map[string]string, len(in))
	maps.Copy(out, in)
	return out
}

// Touch corev1 and explicit imports so static analysis doesn't trip on
// unused-import false positives if tests are pruned later.
var _ = corev1.LocalObjectReference{}

// TestValidateCreate_ExternalEndpointRequiresEnabledFalse asserts the
// invariant that ExternalEndpoint and Enabled cannot both be true. Sites
// either run a service in-cluster *or* point at an external one — never
// both.
func TestValidateCreate_ExternalEndpointRequiresEnabledFalse(t *testing.T) {
	w := newWebhook(t)
	external := "https://smd.platform.example.com"
	c := newFixtureCluster("a")
	c.Spec.Services.SMD.Enabled = true
	c.Spec.Services.SMD.ExternalEndpoint = &external

	_, err := w.ValidateCreate(context.Background(), c)
	expectInvalid(t, err, "smd")
	expectInvalid(t, err, "externalEndpoint")
}

// TestValidateCreate_ExternalEndpointMustBeHTTPURL asserts non-http(s)
// schemes are rejected at admission. A typo like `smd.example.com` (no
// scheme) or `tcp://` should fail closed rather than producing env vars
// that downstream services can't parse.
func TestValidateCreate_ExternalEndpointMustBeHTTPURL(t *testing.T) {
	cases := []struct {
		name string
		url  string
	}{
		{"missing scheme", "smd.example.com"},
		{"unsupported scheme", "tcp://smd.example.com:1234"},
		{"empty host", "https://"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := newWebhook(t)
			c := newFixtureCluster("a")
			c.Spec.Services.SMD.Enabled = false
			c.Spec.Services.SMD.ExternalEndpoint = &tc.url
			_, err := w.ValidateCreate(context.Background(), c)
			expectInvalid(t, err, "externalEndpoint")
		})
	}
}

// TestValidateCreate_ExternalEndpointAcceptedForAllFourServices asserts
// the validation runs over each of the four supported services
// (smd / tokensmith / bootService / metadataService). A regression that
// added the field to ServiceDefaults but only enforced one service would
// pass naive coverage.
func TestValidateCreate_ExternalEndpointAcceptedForAllFourServices(t *testing.T) {
	external := "https://service.platform.example.com"
	mutators := map[string]func(*OpenCHAMIControlPlane){
		"smd": func(c *OpenCHAMIControlPlane) {
			c.Spec.Services.SMD.Enabled = false
			c.Spec.Services.SMD.ExternalEndpoint = &external
		},
		"tokensmith": func(c *OpenCHAMIControlPlane) {
			c.Spec.Services.Tokensmith.Enabled = false
			c.Spec.Services.Tokensmith.ExternalEndpoint = &external
		},
		"bootService": func(c *OpenCHAMIControlPlane) {
			c.Spec.Services.BootService.Enabled = false
			c.Spec.Services.BootService.ExternalEndpoint = &external
		},
		"metadataService": func(c *OpenCHAMIControlPlane) {
			c.Spec.Services.MetadataService.Enabled = false
			c.Spec.Services.MetadataService.ExternalEndpoint = &external
		},
	}
	for svc, mutate := range mutators {
		t.Run(svc, func(t *testing.T) {
			w := newWebhook(t)
			c := newFixtureCluster("a")
			mutate(c)
			if _, err := w.ValidateCreate(context.Background(), c); err != nil {
				t.Errorf("%s: ValidateCreate should accept Enabled=false + valid externalEndpoint, got %v", svc, err)
			}
		})
	}
}

// ---------- CoreDHCP configMapRef ------------------------------------------

func withConfigMapRef(c *OpenCHAMIControlPlane) *OpenCHAMIControlPlane {
	c.Spec.Services.CoreDHCP.LeaseRanges = nil
	c.Spec.Services.CoreDHCP.ConfigMapRef = &CoreDHCPConfigMapRef{Name: "site-coredhcp-config"}
	return c
}

func TestDefault_ConfigMapRefSkipsLeaseDefaults(t *testing.T) {
	w := &OpenCHAMIControlPlaneWebhook{}
	c := withConfigMapRef(newFixtureCluster("alpha"))
	if err := w.Default(context.Background(), c); err != nil {
		t.Fatalf("Default: %v", err)
	}
	dhcp := c.Spec.Services.CoreDHCP
	if dhcp.UnknownLeaseDuration != "" || dhcp.KnownLeaseDuration != "" {
		t.Errorf("lease durations must stay empty with configMapRef, got unknown=%q known=%q",
			dhcp.UnknownLeaseDuration, dhcp.KnownLeaseDuration)
	}
	if dhcp.ConfigMapRef.Key != DefaultCoreDHCPConfigMapKey {
		t.Errorf("configMapRef.key = %q, want %q", dhcp.ConfigMapRef.Key, DefaultCoreDHCPConfigMapKey)
	}

	// Defaulting followed by validation must succeed — the defaulter must
	// not inject fields the validator then rejects as conflicting.
	warnings, err := newWebhook(t).ValidateCreate(context.Background(), c)
	if err != nil {
		t.Fatalf("defaulted configMapRef spec rejected: %v", err)
	}
	if len(warnings) != 0 {
		t.Errorf("expected no warnings, got %v", warnings)
	}
}

func TestValidateCreate_ConfigMapRefMutuallyExclusive(t *testing.T) {
	cases := map[string]struct {
		mutate func(*CoreDHCPSpec)
		field  string
	}{
		"leaseRanges": {func(d *CoreDHCPSpec) {
			d.LeaseRanges = []DHCPLeaseRange{{Subnet: wTestProvision, Start: "10.0.0.100", End: "10.0.0.200"}}
		}, "coreDHCP.leaseRanges"},
		"unknownLeaseDuration": {func(d *CoreDHCPSpec) { d.UnknownLeaseDuration = "5m" }, "coreDHCP.unknownLeaseDuration"},
		"knownLeaseDuration":   {func(d *CoreDHCPSpec) { d.KnownLeaseDuration = "1h" }, "coreDHCP.knownLeaseDuration"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			c := withConfigMapRef(newFixtureCluster("alpha"))
			tc.mutate(&c.Spec.Services.CoreDHCP)
			_, err := newWebhook(t).ValidateCreate(context.Background(), c)
			expectInvalid(t, err, tc.field)
		})
	}
}

func TestValidateCreate_ConfigMapRefRequiresName(t *testing.T) {
	c := withConfigMapRef(newFixtureCluster("alpha"))
	c.Spec.Services.CoreDHCP.ConfigMapRef.Name = ""
	_, err := newWebhook(t).ValidateCreate(context.Background(), c)
	expectInvalid(t, err, "configMapRef.name")
}

func TestValidateCreate_CoreDHCPWithoutConfigSourceWarns(t *testing.T) {
	c := newFixtureCluster("alpha")
	c.Spec.Services.CoreDHCP.LeaseRanges = nil
	warnings, err := newWebhook(t).ValidateCreate(context.Background(), c)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], "neither configMapRef nor leaseRanges") {
		t.Errorf("expected missing-config warning, got %v", warnings)
	}
}
