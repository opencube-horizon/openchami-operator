// Copyright © 2026 OpenCHAMI a Series of LF Projects, LLC
//
// SPDX-License-Identifier: MIT

package reconcilers

import (
	"context"
	"strings"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/record"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	openchamiv1alpha1 "github.com/openchami/openchami-operator/api/v1alpha1"
)

func TestSMDReconciler_DisabledSkips(t *testing.T) {
	scheme := newScheme(t)
	cp := newControlPlane("alpha")
	cp.Spec.Services.SMD.Enabled = false
	cp.Spec.Services.SMD.Replicas = 1
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(cp).Build()

	r := &SMDReconciler{Client: c, Recorder: record.NewFakeRecorder(10)}
	res, err := r.Reconcile(context.Background(), cp)
	if err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if res.RequeueAfter != 0 {
		t.Errorf("expected no requeue when disabled, got %+v", res)
	}

	dep := &appsv1.Deployment{}
	getErr := c.Get(context.Background(), types.NamespacedName{
		Namespace: ControlPlaneNamespace(cp),
		Name:      ServiceSMD,
	}, dep)
	if !apierrors.IsNotFound(getErr) {
		t.Errorf("expected smd Deployment to be absent when disabled, got err=%v", getErr)
	}
	if _, ok := cp.Status.Services[ServiceSMD]; ok {
		t.Errorf("expected no status entry when disabled")
	}
}

func TestSMDReconciler_AppliesDeploymentServicePDB(t *testing.T) {
	scheme := newScheme(t)
	cp := newControlPlane("alpha")
	cp.Spec.Services.SMD.Enabled = true
	cp.Spec.Services.SMD.Replicas = 2
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(cp).Build()

	r := &SMDReconciler{Client: c, Recorder: record.NewFakeRecorder(10)}
	if _, err := r.Reconcile(context.Background(), cp); err != nil {
		t.Fatalf("reconcile: %v", err)
	}

	ns := ControlPlaneNamespace(cp)

	// Deployment.
	dep := &appsv1.Deployment{}
	if err := c.Get(context.Background(), types.NamespacedName{Namespace: ns, Name: ServiceSMD}, dep); err != nil {
		t.Fatalf("getting smd deployment: %v", err)
	}
	if dep.Spec.Replicas == nil || *dep.Spec.Replicas != 2 {
		t.Errorf("expected replicas=2, got %v", dep.Spec.Replicas)
	}
	if dep.Spec.Strategy.Type != appsv1.RollingUpdateDeploymentStrategyType {
		t.Errorf("expected RollingUpdate strategy, got %v", dep.Spec.Strategy.Type)
	}
	if dep.Spec.Strategy.RollingUpdate == nil ||
		dep.Spec.Strategy.RollingUpdate.MaxUnavailable.IntValue() != 0 ||
		dep.Spec.Strategy.RollingUpdate.MaxSurge.IntValue() != 1 {
		t.Errorf("unexpected rollingUpdate config: %+v", dep.Spec.Strategy.RollingUpdate)
	}
	if dep.Spec.Template.Spec.ServiceAccountName != ServiceSMD {
		t.Errorf("expected SA=%q, got %q", ServiceSMD, dep.Spec.Template.Spec.ServiceAccountName)
	}
	if len(dep.Spec.Template.Spec.Containers) != 1 {
		t.Fatalf("expected 1 container, got %d", len(dep.Spec.Template.Spec.Containers))
	}
	container := dep.Spec.Template.Spec.Containers[0]
	// Default to the release-stream image — the release tag lives in
	// builtInImages and bumps with operator releases.
	wantImage, _ := ResolveImage(cp, ServiceSMD)
	if container.Image != wantImage {
		t.Errorf("expected resolved image %q, got %q", wantImage, container.Image)
	}
	if len(container.Ports) != 1 || container.Ports[0].ContainerPort != smdPort {
		t.Errorf("expected single port %d, got %+v", smdPort, container.Ports)
	}

	// SMD_DBPASS env var must reference the right secret/key.
	var foundDBPass bool
	for _, e := range container.Env {
		if e.Name == smdDBPassEnvName {
			foundDBPass = true
			if e.ValueFrom == nil || e.ValueFrom.SecretKeyRef == nil {
				t.Fatalf("SMD_DBPASS missing secretKeyRef")
			}
			wantSecret := SecretName(cp, SuffixSMDDB)
			if e.ValueFrom.SecretKeyRef.Name != wantSecret {
				t.Errorf("expected SMD_DBPASS secret=%q, got %q", wantSecret, e.ValueFrom.SecretKeyRef.Name)
			}
			if e.ValueFrom.SecretKeyRef.Key != VaultKeyDBPassword {
				t.Errorf("expected SMD_DBPASS key=%q, got %q", VaultKeyDBPassword, e.ValueFrom.SecretKeyRef.Key)
			}
		}
	}
	if !foundDBPass {
		t.Errorf("expected SMD_DBPASS env var, got %+v", container.Env)
	}

	// Service.
	svc := &corev1.Service{}
	if err := c.Get(context.Background(), types.NamespacedName{Namespace: ns, Name: ServiceSMD}, svc); err != nil {
		t.Fatalf("getting smd service: %v", err)
	}
	if len(svc.Spec.Ports) != 1 || svc.Spec.Ports[0].Port != smdPort {
		t.Errorf("expected service port %d, got %+v", smdPort, svc.Spec.Ports)
	}

	// PDB.
	pdb := &policyv1.PodDisruptionBudget{}
	if err := c.Get(context.Background(), types.NamespacedName{Namespace: ns, Name: ServiceSMD}, pdb); err != nil {
		t.Fatalf("getting smd pdb: %v", err)
	}
	if pdb.Spec.MinAvailable == nil || pdb.Spec.MinAvailable.IntValue() != 1 {
		t.Errorf("expected pdb minAvailable=1, got %+v", pdb.Spec.MinAvailable)
	}
}

func TestSMDReconciler_RequeuesUntilAvailable(t *testing.T) {
	scheme := newScheme(t)
	cp := newControlPlane("alpha")
	cp.Spec.Services.SMD.Enabled = true
	cp.Spec.Services.SMD.Replicas = 1
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(cp).Build()

	r := &SMDReconciler{Client: c, Recorder: record.NewFakeRecorder(10)}
	res, err := r.Reconcile(context.Background(), cp)
	if err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if res.RequeueAfter == 0 {
		t.Errorf("expected requeue while smd not yet available, got %+v", res)
	}
	st, ok := cp.Status.Services[ServiceSMD]
	if !ok {
		t.Fatalf("expected status.services[smd] to be set")
	}
	if st.Ready {
		t.Errorf("expected status.services[smd].ready=false, got %+v", st)
	}
}

func TestSMDReconciler_configures_OIDC_and_client_certificate_auth(t *testing.T) {
	// Given
	cp := newControlPlane("alpha")
	cp.Spec.Services.SMD.Enabled = true
	cp.Spec.Database.ClientCertAuth = true
	cp.Spec.Services.SMD.UserOIDC = &openchamiv1alpha1.OIDCTrustSpec{
		Issuer: "https://idp.example.test", Audience: "openchami", JWKSURL: "https://idp.example.test/jwks",
	}
	r := &SMDReconciler{}

	// When
	dep := r.buildDeployment(cp)

	// Then
	env := map[string]string{}
	for _, item := range dep.Spec.Template.Spec.Containers[0].Env {
		if _, dup := env[item.Name]; dup {
			t.Errorf("duplicate env %s", item.Name)
		}
		env[item.Name] = item.Value
	}
	if !strings.HasPrefix(env["SMD_JWKS_URL"], "https://idp.example.test/jwks,") {
		t.Errorf("SMD_JWKS_URL = %q", env["SMD_JWKS_URL"])
	}
	if _, exists := env[smdDBPassEnvName]; exists {
		t.Error("SMD_DBPASS must be absent in client-certificate mode")
	}
	if env["SMD_AUTH_BACKEND"] != "tokensmith" || env["SMD_AUTH_AUDIENCES"] != "openchami,hsm" {
		t.Errorf("unexpected auth env: %#v", env)
	}
	if env["SMD_AUTH_ISSUER"] != "https://idp.example.test,https://alpha.test.local" {
		t.Errorf("SMD_AUTH_ISSUER = %q", env["SMD_AUTH_ISSUER"])
	}
	if env["SMD_AUTH_EXTERNAL_ISSUERS"] != "https://idp.example.test" {
		t.Errorf("SMD_AUTH_EXTERNAL_ISSUERS = %q", env["SMD_AUTH_EXTERNAL_ISSUERS"])
	}
	if !strings.Contains(env["SMD_DBOPTS"], "sslmode=verify-full") {
		t.Errorf("SMD_DBOPTS = %q", env["SMD_DBOPTS"])
	}
	for _, item := range dep.Spec.Template.Spec.InitContainers[0].Env {
		if item.Name == smdDBPassEnvName {
			t.Error("smd-init SMD_DBPASS must be absent in client-certificate mode")
		}
	}
	for _, vol := range dep.Spec.Template.Spec.Volumes {
		if vol.Name != "postgres-client" {
			continue
		}
		if vol.Secret.SecretName == "" {
			t.Error("postgres-client volume without a Secret name")
		}
		if mode := vol.Secret.DefaultMode; mode == nil || *mode&^0o640 != 0 {
			t.Errorf("postgres-client key mode %v is wider than lib/pq accepts (0640)", mode)
		}
	}
}

func TestSMDReconciler_ReadyWhenAvailable(t *testing.T) {
	scheme := newScheme(t)
	cp := newControlPlane("alpha")
	cp.Spec.Services.SMD.Enabled = true
	cp.Spec.Services.SMD.Replicas = 1

	// Pre-create the Deployment with status.AvailableReplicas=1 so the
	// reconciler's read-back observes a ready deployment.
	existing := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{
			Name:      ServiceSMD,
			Namespace: ControlPlaneNamespace(cp),
		},
		Status: appsv1.DeploymentStatus{AvailableReplicas: 1},
	}

	c := fake.NewClientBuilder().WithScheme(scheme).
		WithObjects(cp).
		WithStatusSubresource(&appsv1.Deployment{}).
		WithObjects(existing).
		Build()

	r := &SMDReconciler{Client: c, Recorder: record.NewFakeRecorder(10)}
	res, err := r.Reconcile(context.Background(), cp)
	if err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if res.RequeueAfter != 0 {
		t.Errorf("expected no requeue when smd available, got %+v", res)
	}
	st, ok := cp.Status.Services[ServiceSMD]
	if !ok {
		t.Fatalf("expected status.services[smd] to be set")
	}
	if !st.Ready {
		t.Errorf("expected status.services[smd].ready=true, got %+v", st)
	}
}

func TestSMDReconciler_TwoClustersIsolated(t *testing.T) {
	scheme := newScheme(t)
	for _, name := range []string{testControlPlaneRed, testControlPlaneBlue} {
		cp := newControlPlane(name)
		cp.Spec.Services.SMD.Enabled = true
		cp.Spec.Services.SMD.Replicas = 1
		c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(cp).Build()

		r := &SMDReconciler{Client: c, Recorder: record.NewFakeRecorder(10)}
		if _, err := r.Reconcile(context.Background(), cp); err != nil {
			t.Fatalf("reconcile %s: %v", name, err)
		}

		dep := &appsv1.Deployment{}
		if err := c.Get(context.Background(), types.NamespacedName{
			Namespace: "openchami-" + name,
			Name:      ServiceSMD,
		}, dep); err != nil {
			t.Fatalf("getting smd deployment for %s: %v", name, err)
		}
		if dep.Namespace != "openchami-"+name {
			t.Errorf("expected namespace openchami-%s, got %s", name, dep.Namespace)
		}
	}
}

func TestSMDReconciler_TLSDisabledByDefault(t *testing.T) {
	cp := newControlPlane("alpha")
	cp.Spec.Services.SMD.Enabled = true
	// Don't set .tls.enabled — should default to false
	r := &SMDReconciler{}
	dep := r.buildDeployment(cp)

	cont := dep.Spec.Template.Spec.Containers[0]

	// Probes should use HTTP when TLS is disabled
	if cont.StartupProbe.HTTPGet.Scheme != corev1.URISchemeHTTP {
		t.Errorf("expected startupProbe scheme=HTTP when TLS disabled, got %q", cont.StartupProbe.HTTPGet.Scheme)
	}
	if cont.LivenessProbe.HTTPGet.Scheme != corev1.URISchemeHTTP {
		t.Errorf("expected livenessProbe scheme=HTTP when TLS disabled, got %q", cont.LivenessProbe.HTTPGet.Scheme)
	}
	if cont.ReadinessProbe.HTTPGet.Scheme != corev1.URISchemeHTTP {
		t.Errorf("expected readinessProbe scheme=HTTP when TLS disabled, got %q", cont.ReadinessProbe.HTTPGet.Scheme)
	}
}

func TestSMDReconciler_TLSEnabledHTTPSProbes(t *testing.T) {
	cp := newControlPlane("alpha")
	cp.Spec.Services.SMD.Enabled = true
	cp.Spec.Services.SMD.TLS.Enabled = true

	r := &SMDReconciler{}
	dep := r.buildDeployment(cp)

	cont := dep.Spec.Template.Spec.Containers[0]

	// Probes should use HTTPS when TLS is enabled
	if cont.StartupProbe.HTTPGet.Scheme != corev1.URISchemeHTTPS {
		t.Errorf("expected startupProbe scheme=HTTPS when TLS enabled, got %q", cont.StartupProbe.HTTPGet.Scheme)
	}
	if cont.LivenessProbe.HTTPGet.Scheme != corev1.URISchemeHTTPS {
		t.Errorf("expected livenessProbe scheme=HTTPS when TLS enabled, got %q", cont.LivenessProbe.HTTPGet.Scheme)
	}
	if cont.ReadinessProbe.HTTPGet.Scheme != corev1.URISchemeHTTPS {
		t.Errorf("expected readinessProbe scheme=HTTPS when TLS enabled, got %q", cont.ReadinessProbe.HTTPGet.Scheme)
	}
}

func TestSMDReconciler_EndpointSchemeReflectsTLS(t *testing.T) {
	scheme := newScheme(t)

	// Test without TLS
	cpHTTP := newControlPlane("alpha")
	cpHTTP.Spec.Services.SMD.Enabled = true
	cpHTTP.Spec.Services.SMD.TLS.Enabled = false

	existingHTTP := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{
			Name:      ServiceSMD,
			Namespace: ControlPlaneNamespace(cpHTTP),
		},
		Status: appsv1.DeploymentStatus{AvailableReplicas: 1},
	}

	cHTTP := fake.NewClientBuilder().WithScheme(scheme).
		WithObjects(cpHTTP).
		WithStatusSubresource(&appsv1.Deployment{}).
		WithObjects(existingHTTP).
		Build()

	rHTTP := &SMDReconciler{Client: cHTTP, Recorder: record.NewFakeRecorder(10)}
	if _, err := rHTTP.Reconcile(context.Background(), cpHTTP); err != nil {
		t.Fatalf("reconcile HTTP: %v", err)
	}

	if st, ok := cpHTTP.Status.Services[ServiceSMD]; ok {
		if st.Endpoint[:7] != "http://" {
			t.Errorf("expected http:// endpoint when TLS disabled, got %q", st.Endpoint)
		}
	} else {
		t.Errorf("expected status.services[smd] to be set")
	}

	// Test with TLS
	cpHTTPS := newControlPlane("alpha")
	cpHTTPS.Spec.Services.SMD.Enabled = true
	cpHTTPS.Spec.Services.SMD.TLS.Enabled = true

	existingHTTPS := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{
			Name:      ServiceSMD,
			Namespace: ControlPlaneNamespace(cpHTTPS),
		},
		Status: appsv1.DeploymentStatus{AvailableReplicas: 1},
	}

	cHTTPS := fake.NewClientBuilder().WithScheme(scheme).
		WithObjects(cpHTTPS).
		WithStatusSubresource(&appsv1.Deployment{}).
		WithObjects(existingHTTPS).
		Build()

	rHTTPS := &SMDReconciler{Client: cHTTPS, Recorder: record.NewFakeRecorder(10)}
	if _, err := rHTTPS.Reconcile(context.Background(), cpHTTPS); err != nil {
		t.Fatalf("reconcile HTTPS: %v", err)
	}

	if st, ok := cpHTTPS.Status.Services[ServiceSMD]; ok {
		if st.Endpoint[:8] != "https://" {
			t.Errorf("expected https:// endpoint when TLS enabled, got %q", st.Endpoint)
		}
	} else {
		t.Errorf("expected status.services[smd] to be set")
	}
}
