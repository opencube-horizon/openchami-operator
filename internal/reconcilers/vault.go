// Copyright © 2026 OpenCHAMI a Series of LF Projects, LLC
//
// SPDX-License-Identifier: MIT

package reconcilers

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	vsov1beta1 "github.com/hashicorp/vault-secrets-operator/api/v1beta1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	apimeta "k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/record"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	openchamiv1alpha1 "github.com/openchami/openchami-operator/api/v1alpha1"
	"github.com/openchami/openchami-operator/internal/conditions"
	"github.com/openchami/openchami-operator/internal/logging"
	"github.com/openchami/openchami-operator/internal/vault"
)

const (
	vaultRequeueAfter         = 30 * time.Second
	vaultAuthMethodKubernetes = "kubernetes"

	vsoAPIVersion            = "secrets.hashicorp.com/v1beta1"
	vsoKindVaultConnection   = "VaultConnection"
	vsoKindVaultAuth         = "VaultAuth"
	vsoKindVaultStaticSecret = "VaultStaticSecret"

	// appRoleSecretIDKey is the data key VSO reads the AppRole secret_id
	// from when a VaultAuth's appRole.secretRef points at a Kubernetes
	// Secret. VSO expects the SecretID under the key `id`; the RoleID is
	// carried separately in the VaultAuth spec (see buildVaultAuth), so
	// this Secret contains only the SecretID.
	appRoleSecretIDKey = "id"

	// appRoleRoleIDAnnotation records which AppRole RoleID the stored
	// SecretID was generated against. A SecretID is only valid for the
	// specific AppRole incarnation it was minted from, so if Vault (or the
	// AppRole) is recreated the RoleID changes and any previously stored
	// SecretID becomes a stale 403. Binding the SecretID to its RoleID lets
	// ensureAppRoleSecretID detect that mismatch and regenerate, while still
	// preserving a valid SecretID across ordinary reconciles (RoleID
	// unchanged). It also marks the Secret as operator-generated: a
	// user-supplied Secret that predates this operator won't carry the
	// annotation, so we adopt it by writing the annotation on the next
	// (re)generation rather than trusting a bare `id` of unknown provenance.
	appRoleRoleIDAnnotation = "openchami.org/vault-approle-role-id"
)

// vssEntries lists every VaultStaticSecret produced by this reconciler and
// the function that returns its full Vault path. Adding a new entry here is
// the single source of truth — the suffix-only list, the path-by-suffix map,
// and the produced VSS objects all derive from this slice. A test
// (TestVaultStaticSecretSuffixesAllResolveToNonEmptyPaths) asserts that every
// entry's pathFn returns a non-empty path for a sample cluster, so a future
// addition to vault.VaultPaths cannot silently produce a VSS with an empty
// `path:`.
type vssEntry struct {
	Suffix string
	PathFn func(vault.VaultPaths) string
}

var vssEntries = []vssEntry{
	{SuffixSMDDB, func(p vault.VaultPaths) string { return p.DBSMDCredentials }},
	{SuffixBootServiceDB, func(p vault.VaultPaths) string { return p.DBBootServiceCredentials }},
	{SuffixS3Credentials, func(p vault.VaultPaths) string { return p.S3Credentials }},
	{SuffixLogCredentials, func(p vault.VaultPaths) string { return p.LogCredentials }},
	{SuffixTokensmithOIDC, func(p vault.VaultPaths) string { return p.TokensmithOIDC }},
}

// VaultReconciler ensures Vault paths, policies, and VSO resources exist.
type VaultReconciler struct {
	Client      client.Client
	Recorder    record.EventRecorder
	VaultClient vault.Client
}

func (r *VaultReconciler) Reconcile(ctx context.Context, cp *openchamiv1alpha1.OpenCHAMIControlPlane) (ctrl.Result, error) {
	log := logging.Enrich(ctx, cp, "vault")
	log.Info("reconciling vault configuration")

	if cp.Spec.Platform.Vault.Address == "" {
		if err := r.ensureKubernetesSecrets(ctx, cp); err != nil {
			return r.fail(cp, fmt.Errorf("ensuring Kubernetes secrets: %w", err))
		}
		apimeta.SetStatusCondition(&cp.Status.Conditions, metav1.Condition{
			Type:               conditions.ConditionVaultConfigured,
			Status:             metav1.ConditionTrue,
			Reason:             conditions.ReasonNotConfigured,
			Message:            "Vault not used; Kubernetes Secrets are managed directly",
			ObservedGeneration: cp.Generation,
		})
		cp.Status.VaultPathPrefix = ""
		return ctrl.Result{}, nil
	}

	if r.VaultClient == nil {
		apimeta.SetStatusCondition(&cp.Status.Conditions, metav1.Condition{
			Type:               conditions.ConditionVaultConfigured,
			Status:             metav1.ConditionFalse,
			Reason:             conditions.ReasonError,
			Message:            "vault client not configured",
			ObservedGeneration: cp.Generation,
		})
		return ctrl.Result{RequeueAfter: vaultRequeueAfter}, nil
	}

	if err := r.VaultClient.IsReachable(ctx); err != nil {
		apimeta.SetStatusCondition(&cp.Status.Conditions, metav1.Condition{
			Type:               conditions.ConditionVaultConfigured,
			Status:             metav1.ConditionFalse,
			Reason:             conditions.ReasonUnreachable,
			Message:            fmt.Sprintf("vault unreachable: %v", err),
			ObservedGeneration: cp.Generation,
		})
		RecordConditionEvent(r.Recorder, cp, corev1.EventTypeWarning,
			conditions.ReasonUnreachable, "Vault is unreachable; will retry")
		return ctrl.Result{RequeueAfter: vaultRequeueAfter}, nil
	}

	paths := vault.Paths(cp.Spec.ClusterName)

	if err := r.VaultClient.EnsureKVMount(ctx, paths.KVMount); err != nil {
		return r.fail(cp, fmt.Errorf("ensuring kv mount: %w", err))
	}

	if err := r.ensureClusterSecrets(ctx, paths); err != nil {
		return r.fail(cp, err)
	}

	if err := r.VaultClient.EnsurePolicy(ctx, paths.PolicyServices,
		vault.ServicesPolicy(cp.Spec.ClusterName)); err != nil {
		return r.fail(cp, fmt.Errorf("ensuring policy: %w", err))
	}

	var appRoleID string
	switch cp.Spec.Platform.Vault.AuthMethod {
	case openchamiv1alpha1.VaultAuthMethodAppRole:
		// EnsureAppRole returns the role_id UUID Vault assigned. We thread
		// it through to applyVSOResources so the VaultAuth CR carries the
		// actual UUID rather than the AppRole name — VSO uses RoleID as
		// the credential and rejects logins keyed on a name.
		roleID, err := r.VaultClient.EnsureAppRole(ctx, paths.AppRoleServices, vault.AppRoleConfig{
			Policies:    []string{paths.PolicyServices},
			TokenTTL:    "15m",
			TokenMaxTTL: "1h",
			SecretIDTTL: "0",
		})
		if err != nil {
			return r.fail(cp, fmt.Errorf("ensuring approle: %w", err))
		}
		appRoleID = roleID

		// The operator owns the whole AppRole credential lifecycle: having
		// created the AppRole (RoleID above) it must also supply VSO with a
		// SecretID. VSO reads the SecretID from the Kubernetes Secret named
		// by spec.platform.vault.appRoleSecretRef; if that Secret is missing
		// (fresh install, or the namespace was deleted and recreated) VSO
		// logins fail with 403 and no VaultStaticSecret ever materializes.
		// ensureAppRoleSecretID generates a SecretID and writes the Secret,
		// but only when it is absent, empty, or bound to a stale RoleID, so a
		// valid SecretID is never rotated out from under a working VSO.
		if err := r.ensureAppRoleSecretID(ctx, cp, paths, appRoleID); err != nil {
			return r.fail(cp, fmt.Errorf("ensuring approle secret-id: %w", err))
		}
	default: // kubernetes
		if err := r.VaultClient.EnsureKubernetesRole(ctx, paths.K8sRoleServices, vault.KubernetesRoleConfig{
			BoundServiceAccountNames:      serviceAccountNames,
			BoundServiceAccountNamespaces: []string{ControlPlaneNamespace(cp)},
			Policies:                      []string{paths.PolicyServices},
			TokenTTL:                      "15m",
		}); err != nil {
			return r.fail(cp, fmt.Errorf("ensuring k8s role: %w", err))
		}
	}

	if cp.Spec.Services.Tokensmith.OIDCProvider == tokensmithOIDCProviderVault {
		// EnsureOIDCConfig ensures the shared named "openchami" OIDC provider
		// and this cluster's confidential + public clients. The provider issuer
		// MUST be scheme+host(+port) with no path; Vault appends the provider
		// path itself when minting `iss`. The canonical issuer is
		// spec.platform.vault.oidcIssuer when set, otherwise
		// spec.platform.vault.address (see VaultOIDCIssuerBase) — the SAME source
		// tokensmith uses for TOKENSMITH_OIDC_PROVIDER, so the minted `iss`
		// exactly matches what tokensmith validates against. It is deliberately
		// distinct from the Vault dial address: the operator may talk to Vault
		// over an internal .svc URL (spec.platform.vault.address) while
		// advertising a different canonical issuer. The provider is shared and
		// the operator never writes the Vault-GLOBAL identity/oidc/config, so
		// control planes cannot race on a shared client list (#57); allowed
		// clients are the fixed wildcard. Control planes sharing this Vault MUST
		// agree on the canonical issuer — a disagreement is surfaced as a
		// configuration conflict (below), never silently overwritten (#58). The
		// cluster-name partition is carried by the per-cluster clients
		// (`openchami-<clusterName>-*`) and key inside EnsureOIDCConfig.
		issuer := VaultOIDCIssuerBase(cp)
		creds, err := r.VaultClient.EnsureOIDCConfig(ctx, cp.Spec.ClusterName, vault.OIDCConfig{
			IssuerURL:       issuer,
			CLIRedirectURIs: cp.Spec.Services.Tokensmith.CLIOIDC.RedirectURIs,
			CLIAssignments:  cp.Spec.Services.Tokensmith.CLIOIDC.Assignments,
		})
		if err != nil {
			// An issuer conflict means another control plane sharing this Vault
			// already pinned the shared "openchami" provider to a different
			// issuer. This is a configuration error (the two control planes
			// disagree on spec.platform.vault.oidcIssuer / address), not a
			// transient failure; surface it verbatim so the operator can
			// reconcile the specs rather than silently overwriting shared state.
			if _, ok := errors.AsType[*vault.OIDCIssuerConflictError](err); ok {
				return r.fail(cp, fmt.Errorf("oidc provider issuer conflict: %w", err))
			}
			return r.fail(cp, fmt.Errorf("ensuring oidc config: %w", err))
		}
		// EnsureOIDCConfig also created a separate public PKCE CLI client, but
		// only the confidential TokenSmith client's generated client_id and
		// client_secret cross this boundary into the tokensmith Secret. Persist
		// those credentials into the TokenSmith OIDC KV path (overwriting the
		// random seed) so VSO materializes them into the
		// openchami-<cluster>-tokensmith-oidc Secret. CLI users receive the
		// public client_id (never this client_secret).
		oidcData := map[string]any{
			tokensmithOIDCClientIDKey:     creds.ClientID,
			tokensmithOIDCClientSecretKey: creds.ClientSecret,
		}
		if err := r.VaultClient.EnsureSecret(ctx, paths.TokensmithOIDC, oidcData, true); err != nil {
			return r.fail(cp, fmt.Errorf("storing oidc client credentials: %w", err))
		}
		// Surface the public CLI client_id so CLI tooling can discover which
		// client to log in with. It is a public (PKCE) client and has no secret.
		if creds.CLIClientID != "" {
			cliData := map[string]any{tokensmithOIDCClientIDKey: creds.CLIClientID}
			if err := r.VaultClient.EnsureSecret(ctx, paths.CLIOIDC, cliData, true); err != nil {
				return r.fail(cp, fmt.Errorf("storing cli oidc client_id: %w", err))
			}
		}
	}

	if err := r.applyVSOResources(ctx, cp, paths, appRoleID); err != nil {
		return r.fail(cp, err)
	}

	apimeta.SetStatusCondition(&cp.Status.Conditions, metav1.Condition{
		Type:               conditions.ConditionVaultConfigured,
		Status:             metav1.ConditionTrue,
		Reason:             conditions.ReasonReady,
		Message:            "Vault paths, policies, and VSO resources configured",
		ObservedGeneration: cp.Generation,
	})
	cp.Status.VaultPathPrefix = paths.SecretPrefix
	return ctrl.Result{}, nil
}

func (r *VaultReconciler) Describe(cp *openchamiv1alpha1.OpenCHAMIControlPlane) ([]client.Object, error) {
	if cp.Spec.Platform.Vault.Address == "" {
		return r.describeKubernetesSecrets(cp), nil
	}
	paths := vault.Paths(cp.Spec.ClusterName)
	objs := make([]client.Object, 0, 2+len(vssEntries))
	// Describe must not contact external services (per SubReconciler contract),
	// so we don't have the live AppRole UUID. The role NAME is emitted instead
	// as a placeholder; the real UUID is filled in by Reconcile.
	objs = append(objs, r.buildVaultConnection(cp), r.buildVaultAuth(cp, ""))
	for _, e := range vssEntries {
		objs = append(objs, r.buildVaultStaticSecret(cp, e.Suffix, paths))
	}
	return objs, nil
}

func (r *VaultReconciler) ensureKubernetesSecrets(ctx context.Context, cp *openchamiv1alpha1.OpenCHAMIControlPlane) error {
	for _, spec := range dbRoleSpecs {
		if cp.Spec.Database.ClientCertAuth && spec.Role == ServiceSMD {
			continue
		}
		password, err := randomHex(32)
		if err != nil {
			return fmt.Errorf("generating password for %s: %w", spec.Role, err)
		}
		if err := r.ensureSecret(ctx, cp, spec.SecretName(cp), map[string][]byte{
			VaultKeyDBUsername: []byte(spec.Role),
			VaultKeyDBPassword: []byte(password),
		}); err != nil {
			return err
		}
	}

	if cp.Spec.Services.Tokensmith.OIDCProvider == tokensmithOIDCProviderVault {
		return fmt.Errorf("services.tokensmith.oidcProvider must be external when Vault is not configured")
	}
	return nil
}

func (r *VaultReconciler) ensureSecret(ctx context.Context, cp *openchamiv1alpha1.OpenCHAMIControlPlane, name string, data map[string][]byte) error {
	key := types.NamespacedName{Namespace: ControlPlaneNamespace(cp), Name: name}
	var existing corev1.Secret
	if err := r.Client.Get(ctx, key, &existing); err == nil {
		return nil
	} else if !apierrors.IsNotFound(err) {
		return fmt.Errorf("reading Secret %s/%s: %w", key.Namespace, key.Name, err)
	}

	secret := &corev1.Secret{
		TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Secret"},
		ObjectMeta: metav1.ObjectMeta{
			Name:      name,
			Namespace: ControlPlaneNamespace(cp),
			Labels: map[string]string{
				"app.kubernetes.io/managed-by": "openchami-operator",
				"openchami.org/cluster":        cp.Spec.ClusterName,
			},
		},
		Type: corev1.SecretTypeOpaque,
		Data: data,
	}
	if err := r.Client.Patch(ctx, secret, client.Apply, client.FieldOwner(fieldManager)); err != nil { //nolint:staticcheck // SSA via Patch
		return fmt.Errorf("applying Secret %s/%s: %w", secret.Namespace, secret.Name, err)
	}
	return nil
}

func (r *VaultReconciler) describeKubernetesSecrets(cp *openchamiv1alpha1.OpenCHAMIControlPlane) []client.Object {
	objects := make([]client.Object, 0, len(dbRoleSpecs))
	for _, spec := range dbRoleSpecs {
		if cp.Spec.Database.ClientCertAuth && spec.Role == ServiceSMD {
			continue
		}
		objects = append(objects, &corev1.Secret{
			TypeMeta:   metav1.TypeMeta{APIVersion: "v1", Kind: "Secret"},
			ObjectMeta: metav1.ObjectMeta{Name: spec.SecretName(cp), Namespace: ControlPlaneNamespace(cp)},
		})
	}
	return objects
}

func (r *VaultReconciler) fail(cp *openchamiv1alpha1.OpenCHAMIControlPlane, err error) (ctrl.Result, error) {
	apimeta.SetStatusCondition(&cp.Status.Conditions, metav1.Condition{
		Type:               conditions.ConditionVaultConfigured,
		Status:             metav1.ConditionFalse,
		Reason:             conditions.ReasonError,
		Message:            err.Error(),
		ObservedGeneration: cp.Generation,
	})
	return ctrl.Result{}, err
}

// ensureClusterSecrets writes seed credentials into Vault, never overwriting
// values that already exist.
//
// One Vault path per consumer: each per-service db path carries a
// `username`/`password` pair (the kubernetes.io/basic-auth shape). VSO
// materializes each path as a Secret in the cluster namespace; CNPG's
// managed.roles references the Secret by name to set the role's
// password, and the consumer Deployment references the same Secret for
// its DB env vars.
//
// CNPG **validates** that the Secret's `username` key matches the
// role name declared in managed.roles, refusing to reconcile the role
// otherwise (error: `wrong username '<seen>' in secret, expected
// '<role>'`). Seeds therefore derive the username from dbRoleSpecs
// directly — same slice the DatabaseReconciler hands to CNPG — so the
// two sides cannot drift. The single source of truth is
// dbRoleSpec.Role.
func (r *VaultReconciler) ensureClusterSecrets(ctx context.Context, paths vault.VaultPaths) error {
	// vaultPathByRole maps each dbRoleSpec to the Vault path that
	// stores its credentials. Kept here (rather than as a field on
	// dbRoleSpec) so the reconcilers package doesn't have to import
	// vault.VaultPaths.
	vaultPathByRole := map[string]string{
		ServiceSMD:        paths.DBSMDCredentials,
		bootServiceDBName: paths.DBBootServiceCredentials,
	}
	for _, spec := range dbRoleSpecs {
		path, ok := vaultPathByRole[spec.Role]
		if !ok {
			return fmt.Errorf("no vault path registered for db role %q (extend vaultPathByRole)", spec.Role)
		}
		password, err := randomHex(32)
		if err != nil {
			return fmt.Errorf("generating password for %s: %w", path, err)
		}
		data := map[string]any{
			VaultKeyDBUsername: spec.Role, // must match managed.roles[].name exactly
			VaultKeyDBPassword: password,
		}
		if err := r.VaultClient.EnsureSecret(ctx, path, data, false); err != nil {
			return fmt.Errorf("ensuring secret %s: %w", path, err)
		}
	}

	type seed struct {
		path string
		keys []string
	}
	for _, s := range []seed{
		{paths.S3Credentials, []string{"access_key", "secret_key"}},
		{paths.LogCredentials, []string{"access_key", "secret_key"}},
		// Seed both client_id and client_secret so the tokensmith OIDC Secret
		// always carries both keys (the tokensmith Deployment references both
		// via SecretKeyRef). For oidcProvider=vault these random seeds are
		// immediately overwritten with the Vault-generated OIDC client
		// credentials in Reconcile; for oidcProvider=external they act as
		// placeholders operators can override.
		{paths.TokensmithOIDC, []string{"client_id", "client_secret"}},
	} {
		data := make(map[string]any, len(s.keys))
		for _, k := range s.keys {
			v, err := randomHex(32)
			if err != nil {
				return fmt.Errorf("generating random for %s: %w", k, err)
			}
			data[k] = v
		}
		if err := r.VaultClient.EnsureSecret(ctx, s.path, data, false); err != nil {
			return fmt.Errorf("ensuring secret %s: %w", s.path, err)
		}
	}
	return nil
}

func (r *VaultReconciler) applyVSOResources(ctx context.Context, cp *openchamiv1alpha1.OpenCHAMIControlPlane, paths vault.VaultPaths, appRoleID string) error {
	objs := make([]client.Object, 0, 2+len(vssEntries))
	objs = append(objs, r.buildVaultConnection(cp), r.buildVaultAuth(cp, appRoleID))
	for _, e := range vssEntries {
		objs = append(objs, r.buildVaultStaticSecret(cp, e.Suffix, paths))
	}

	for _, obj := range objs {
		if err := r.Client.Patch(ctx, obj, client.Apply, //nolint:staticcheck // SSA via Patch
			client.ForceOwnership, client.FieldOwner(fieldManager)); err != nil {
			return fmt.Errorf("applying %s/%s: %w",
				obj.GetObjectKind().GroupVersionKind().Kind, obj.GetName(), err)
		}
	}
	return nil
}

// ensureAppRoleSecretID generates an AppRole secret_id and materializes the
// Kubernetes Secret VSO reads it from. This closes the bootstrap and
// namespace-recreation gap (issue #54): the operator already owns the AppRole
// (policy, role, RoleID → VaultAuth), so it also owns the SecretID rather than
// leaving it to an out-of-band administrator step.
//
// The Secret is named by spec.platform.vault.appRoleSecretRef and lives in the
// control-plane namespace. VSO reads the SecretID from the key `id`
// (appRoleSecretIDKey); the RoleID is supplied separately via the VaultAuth
// spec, so this Secret carries only the SecretID.
//
// Regeneration policy — generate a fresh SecretID only when one of:
//
//   - the Secret is absent (fresh install, or the namespace was deleted and
//     recreated);
//   - the Secret carries an empty/missing `id`;
//   - the stored SecretID was minted against a *different* RoleID than the
//     current AppRole (Vault or the AppRole was reset/recreated, so the old
//     SecretID is now a stale 403). The binding is recorded in the
//     appRoleRoleIDAnnotation.
//
// Otherwise the existing SecretID is preserved untouched. Because the AppRole
// is created with SecretIDTTL="0" (non-expiring), a SecretID minted against the
// current RoleID stays valid indefinitely, so regenerating on every reconcile
// would needlessly leak SecretIDs in Vault and churn VSO's cached login.
//
// A Secret lacking the RoleID annotation (e.g. one an administrator created by
// hand before this operator version) is treated as unbound and regenerated so
// the operator can take ownership with a SecretID of known provenance; the
// annotation it writes marks the Secret operator-generated from then on. An
// admin who wants to force rotation deletes the Secret (or clears its `id`).
//
// The operator-written Secret carries the standard managed-by / app labels so
// it is identifiable as operator-generated. No ownerReference is set: the
// OpenCHAMIControlPlane is namespaced and typically lives in a *different*
// namespace than the control plane it manages, and Kubernetes forbids a
// cross-namespace owner. Cleanup instead happens when the control plane is
// deleted and the operator tears down the entire openchami-<cluster> namespace
// (see the controller's deletion path), which garbage-collects this Secret.
func (r *VaultReconciler) ensureAppRoleSecretID(ctx context.Context, cp *openchamiv1alpha1.OpenCHAMIControlPlane, paths vault.VaultPaths, roleID string) error {
	ref := cp.Spec.Platform.Vault.AppRoleSecretRef
	if ref == nil || ref.Name == "" {
		// The admission webhook requires appRoleSecretRef when
		// authMethod=appRole, so this should be unreachable; guard anyway so
		// a misconfigured object fails loudly rather than panicking.
		return fmt.Errorf("appRoleSecretRef must be set when authMethod is appRole")
	}
	ns := ControlPlaneNamespace(cp)

	var existing corev1.Secret
	err := r.Client.Get(ctx, types.NamespacedName{Namespace: ns, Name: ref.Name}, &existing)
	switch {
	case err == nil:
		// Preserve the existing SecretID only when it is non-empty AND was
		// minted against the current RoleID. A RoleID mismatch (or a missing
		// binding annotation) means the stored SecretID cannot be trusted to
		// authenticate, so fall through and regenerate.
		id, hasID := existing.Data[appRoleSecretIDKey]
		boundRoleID := existing.Annotations[appRoleRoleIDAnnotation]
		if hasID && len(id) > 0 && boundRoleID == roleID && roleID != "" {
			return nil
		}
	case apierrors.IsNotFound(err):
		// Fall through: create the Secret below.
	default:
		return fmt.Errorf("reading approle secret %s/%s: %w", ns, ref.Name, err)
	}

	secretID, err := r.VaultClient.GenerateSecretID(ctx, paths.AppRoleServices)
	if err != nil {
		return fmt.Errorf("generating secret-id for %s: %w", paths.AppRoleServices, err)
	}
	if secretID == "" {
		return fmt.Errorf("vault returned an empty secret-id for %s", paths.AppRoleServices)
	}

	secret := &corev1.Secret{
		TypeMeta: metav1.TypeMeta{APIVersion: coreAPIVersion, Kind: "Secret"},
		ObjectMeta: metav1.ObjectMeta{
			Name:      ref.Name,
			Namespace: ns,
			Labels: map[string]string{
				labelManagedBy: managedByValue,
				labelAppName:   "vault-approle",
			},
			Annotations: map[string]string{
				appRoleRoleIDAnnotation: roleID,
			},
		},
		Type: corev1.SecretTypeOpaque,
		Data: map[string][]byte{
			appRoleSecretIDKey: []byte(secretID),
		},
	}
	if err := r.Client.Patch(ctx, secret, client.Apply, //nolint:staticcheck // SSA via Patch
		client.ForceOwnership, client.FieldOwner(fieldManager)); err != nil {
		return fmt.Errorf("applying approle secret %s/%s: %w", ns, ref.Name, err)
	}

	RecordConditionEvent(r.Recorder, cp, corev1.EventTypeNormal,
		conditions.ReasonReady,
		fmt.Sprintf("Provisioned AppRole SecretID into Secret %s/%s for VSO", ns, ref.Name))
	return nil
}

func (r *VaultReconciler) buildVaultConnection(cp *openchamiv1alpha1.OpenCHAMIControlPlane) *vsov1beta1.VaultConnection {
	return &vsov1beta1.VaultConnection{
		TypeMeta: metav1.TypeMeta{APIVersion: vsoAPIVersion, Kind: vsoKindVaultConnection},
		ObjectMeta: metav1.ObjectMeta{
			Name:      "openchami-" + cp.Spec.ClusterName,
			Namespace: ControlPlaneNamespace(cp),
		},
		Spec: vsov1beta1.VaultConnectionSpec{
			Address: cp.Spec.Platform.Vault.Address,
		},
	}
}

// buildVaultAuth produces the VaultAuth CR for VSO. appRoleID is the UUID
// returned by Vault for the AppRole — Reconcile threads it through after
// EnsureAppRole. When called from Describe (which must not contact Vault),
// appRoleID is "" and the AppRole name is emitted as an informational
// placeholder; the live VaultAuth always carries the UUID.
func (r *VaultReconciler) buildVaultAuth(cp *openchamiv1alpha1.OpenCHAMIControlPlane, appRoleID string) *vsov1beta1.VaultAuth {
	paths := vault.Paths(cp.Spec.ClusterName)
	connRef := "openchami-" + cp.Spec.ClusterName
	auth := &vsov1beta1.VaultAuth{
		TypeMeta: metav1.TypeMeta{APIVersion: vsoAPIVersion, Kind: vsoKindVaultAuth},
		ObjectMeta: metav1.ObjectMeta{
			Name:      "openchami-" + cp.Spec.ClusterName,
			Namespace: ControlPlaneNamespace(cp),
		},
		Spec: vsov1beta1.VaultAuthSpec{
			VaultConnectionRef: connRef,
		},
	}
	if cp.Spec.Platform.Vault.AuthMethod == openchamiv1alpha1.VaultAuthMethodAppRole {
		auth.Spec.Method = "appRole"
		auth.Spec.Mount = "approle"
		ref := ""
		if cp.Spec.Platform.Vault.AppRoleSecretRef != nil {
			ref = cp.Spec.Platform.Vault.AppRoleSecretRef.Name
		}
		roleID := appRoleID
		if roleID == "" {
			roleID = paths.AppRoleServices // Describe-only placeholder
		}
		auth.Spec.AppRole = &vsov1beta1.VaultAuthConfigAppRole{
			RoleID:    roleID,
			SecretRef: ref,
		}
	} else {
		auth.Spec.Method = vaultAuthMethodKubernetes
		auth.Spec.Mount = vaultAuthMethodKubernetes
		auth.Spec.Kubernetes = &vsov1beta1.VaultAuthConfigKubernetes{
			Role:           paths.K8sRoleServices,
			ServiceAccount: configReaderName,
		}
	}
	return auth
}

func (r *VaultReconciler) buildVaultStaticSecret(cp *openchamiv1alpha1.OpenCHAMIControlPlane, suffix string, paths vault.VaultPaths) *vsov1beta1.VaultStaticSecret {
	for _, e := range vssEntries {
		if e.Suffix == suffix {
			return r.buildVaultStaticSecretAt(cp, suffix, paths.KVMount, e.PathFn(paths))
		}
	}
	// Caller passed a suffix not in vssEntries — fail loudly rather than
	// silently returning a VSS with an empty path. The unit test
	// TestVaultStaticSecretSuffixesAllResolveToNonEmptyPaths catches this in CI.
	panic(fmt.Sprintf("buildVaultStaticSecret: unknown suffix %q (add to vssEntries in vault.go)", suffix))
}

func (r *VaultReconciler) buildVaultStaticSecretAt(cp *openchamiv1alpha1.OpenCHAMIControlPlane, suffix, mount, fullPath string) *vsov1beta1.VaultStaticSecret {
	// fullPath includes the mount; VSO expects mount and sub-path separately.
	sub := fullPath
	if len(fullPath) > len(mount)+1 {
		sub = fullPath[len(mount)+1:]
	}
	return &vsov1beta1.VaultStaticSecret{
		TypeMeta: metav1.TypeMeta{APIVersion: vsoAPIVersion, Kind: vsoKindVaultStaticSecret},
		ObjectMeta: metav1.ObjectMeta{
			Name:      "openchami-" + cp.Spec.ClusterName + "-" + suffix,
			Namespace: ControlPlaneNamespace(cp),
		},
		Spec: vsov1beta1.VaultStaticSecretSpec{
			VaultAuthRef: "openchami-" + cp.Spec.ClusterName,
			RefreshAfter: "1h",
			Destination: vsov1beta1.Destination{
				Name:   "openchami-" + cp.Spec.ClusterName + "-" + suffix,
				Create: true,
			},
			VaultStaticSecretCommon: vsov1beta1.VaultStaticSecretCommon{
				Mount: mount,
				Path:  sub,
				Type:  "kv-v2",
			},
		},
	}
}

func randomHex(nBytes int) (string, error) {
	buf := make([]byte, nBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}
