/*
Copyright 2026.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package controller

import (
	"context"
	"fmt"
	"slices"
	"time"

	"k8s.io/apimachinery/pkg/api/equality"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/events"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"

	v1 "github.com/scclabs/sshgw/api/v1alpha1"
	"github.com/scclabs/sshgw/pkg/sshgateway"
)

const maxServiceNameLength = 63

// SSHAccessPolicyReconciler validates SSHAccessPolicy resources, reports active
// (non-expired) CIDR counts and Accepted status conditions, and requeues when
// temporary CIDR entries expire.
type SSHAccessPolicyReconciler struct {
	client.Client
	// Recorder emits Kubernetes Events on condition transitions.
	Recorder events.EventRecorder
	// Now returns the current time; defaults to time.Now when nil.
	Now func() time.Time
}

func (r *SSHAccessPolicyReconciler) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

// +kubebuilder:rbac:groups=sshgw.scclabs.dev,resources=sshaccesspolicies,verbs=get;list;watch
// +kubebuilder:rbac:groups=sshgw.scclabs.dev,resources=sshaccesspolicies/status,verbs=get;update;patch
// +kubebuilder:rbac:groups="",resources=events,verbs=create;patch
// +kubebuilder:rbac:groups=events.k8s.io,resources=events,verbs=create;patch

// Reconcile validates the SSHAccessPolicy and updates its status.
func (r *SSHAccessPolicyReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	orig := &v1.SSHAccessPolicy{}
	if err := r.Get(ctx, req.NamespacedName, orig); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	if !orig.DeletionTimestamp.IsZero() {
		return ctrl.Result{}, nil
	}
	now := r.now()
	ev := evaluateAccessPolicy(orig, now)

	// Cache has UnsafeDisableDeepCopy enabled on SSHAccessPolicy; copy before mutating.
	pol := orig.DeepCopy()
	gen := pol.Generation
	switch {
	case ev.disabled:
		pol.Status.ActiveAllowedCIDRs = 0
		pol.Status.ActiveDeniedCIDRs = 0
		setSSHCondition(&pol.Status.Conditions, gen, v1.SSHConditionAccepted, metav1.ConditionFalse,
			v1.SSHReasonDisabled, "the SSHAccessPolicy is disabled")
	case ev.invalidReason != "":
		pol.Status.ActiveAllowedCIDRs = 0
		pol.Status.ActiveDeniedCIDRs = 0
		setSSHCondition(&pol.Status.Conditions, gen, v1.SSHConditionAccepted, metav1.ConditionFalse,
			ev.invalidReason, ev.invalidMsg)
	default:
		pol.Status.ActiveAllowedCIDRs = int32(len(ev.policy.AllowedCIDRs))
		pol.Status.ActiveDeniedCIDRs = int32(len(ev.policy.DeniedCIDRs))
		msg := "the SSHAccessPolicy is active"
		if ev.policy.AllowListMode && len(ev.policy.AllowedCIDRs) == 0 {
			msg = "the SSHAccessPolicy is active with no non-expired allowedCIDRs (denying all connections fail-closed)"
		}
		setSSHCondition(&pol.Status.Conditions, gen, v1.SSHConditionAccepted, metav1.ConditionTrue,
			v1.SSHReasonAccepted, msg)
	}

	if !equality.Semantic.DeepEqual(orig.Status, pol.Status) {
		if err := r.Status().Patch(ctx, pol, client.MergeFrom(orig)); err != nil {
			return ctrl.Result{}, err
		}
		emitConditionTransitionEvents(r.Recorder, pol, orig.Status.Conditions, pol.Status.Conditions)
	}
	return ctrl.Result{RequeueAfter: requeueDurationForExpiry(ev.nextExpiry, now)}, nil
}

// SetupWithManager registers the SSHAccessPolicy controller.
func (r *SSHAccessPolicyReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		Named("sshaccesspolicy").
		For(&v1.SSHAccessPolicy{}, builder.WithPredicates(generationOrDeletionPredicate())).
		Complete(r)
}

type accessPolicyEval struct {
	disabled      bool
	invalidReason string
	invalidMsg    string
	policy        sshgateway.AccessPolicy
	nextExpiry    time.Time
}

func accessPolicyAppliesToService(pol *v1.SSHAccessPolicy, serviceName string) bool {
	if len(pol.Spec.TargetServiceNames) == 0 {
		return true
	}
	return slices.Contains(pol.Spec.TargetServiceNames, serviceName)
}

// evaluateAccessPolicy validates pol and resolves its active CIDRs at now.
// On validation errors, policy is always populated with AllowListMode=true and
// empty AllowedCIDRs so the gateway fails closed rather than silently bypassing
// a broken security policy.
func evaluateAccessPolicy(pol *v1.SSHAccessPolicy, now time.Time) accessPolicyEval {
	if pol.Spec.Disabled {
		return accessPolicyEval{disabled: true}
	}
	failClosed := sshgateway.AccessPolicy{AllowListMode: true}

	mode := pol.Spec.Mode
	if mode == "" {
		mode = v1.SSHAccessPolicyModeAllowList
	}
	var allowListMode bool
	switch mode {
	case v1.SSHAccessPolicyModeAllowList:
		allowListMode = true
	case v1.SSHAccessPolicyModeDenyOnly:
		allowListMode = false
		if len(pol.Spec.AllowedCIDRs) > 0 {
			return accessPolicyEval{
				invalidReason: v1.SSHReasonInvalid,
				invalidMsg:    "allowedCIDRs is not allowed when mode is DenyOnly (enforcing fail-closed)",
				policy:        failClosed,
			}
		}
	default:
		return accessPolicyEval{
			invalidReason: v1.SSHReasonInvalid,
			invalidMsg:    fmt.Sprintf("unsupported mode %q (enforcing fail-closed)", mode),
			policy:        failClosed,
		}
	}

	for _, svcName := range pol.Spec.TargetServiceNames {
		if !isValidDNSLabel(svcName, maxServiceNameLength) {
			return accessPolicyEval{
				invalidReason: v1.SSHReasonInvalid,
				invalidMsg:    fmt.Sprintf("invalid targetServiceNames entry %q (enforcing fail-closed)", svcName),
				policy:        failClosed,
			}
		}
	}

	activeAllowed, nextAllowExp, err := evaluatePolicyCIDRList(pol.Spec.AllowedCIDRs, now)
	if err != nil {
		return accessPolicyEval{
			invalidReason: v1.SSHReasonInvalidCIDR,
			invalidMsg:    fmt.Sprintf("invalid allowedCIDRs: %v (enforcing fail-closed)", err),
			policy:        failClosed,
		}
	}
	activeDenied, nextDenyExp, err := evaluatePolicyCIDRList(pol.Spec.DeniedCIDRs, now)
	if err != nil {
		return accessPolicyEval{
			invalidReason: v1.SSHReasonInvalidCIDR,
			invalidMsg:    fmt.Sprintf("invalid deniedCIDRs: %v (enforcing fail-closed)", err),
			policy:        failClosed,
		}
	}

	nextExpiry := earlierNonZeroTime(nextAllowExp, nextDenyExp)
	return accessPolicyEval{
		policy: sshgateway.AccessPolicy{
			AllowListMode: allowListMode,
			AllowedCIDRs:  activeAllowed,
			DeniedCIDRs:   activeDenied,
		},
		nextExpiry: nextExpiry,
	}
}

func evaluatePolicyCIDRList(entries []v1.SSHAccessPolicyCIDR, now time.Time) ([]string, time.Time, error) {
	if len(entries) == 0 {
		return nil, time.Time{}, nil
	}
	rawActive := make([]string, 0, len(entries))
	var nextExpiry time.Time
	for i := range entries {
		e := &entries[i]
		// Validate syntax even for expired entries so typos are never hidden.
		if _, err := sshgateway.ParseCIDRList([]string{e.CIDR}); err != nil {
			return nil, time.Time{}, err
		}
		if e.ExpiresAt != nil {
			exp := e.ExpiresAt.Time
			if !now.Before(exp) {
				continue
			}
			nextExpiry = earlierNonZeroTime(nextExpiry, exp)
		}
		rawActive = append(rawActive, e.CIDR)
	}
	if len(rawActive) == 0 {
		return nil, nextExpiry, nil
	}
	clean, err := sshgateway.ParseCIDRList(rawActive)
	if err != nil {
		return nil, time.Time{}, err
	}
	return clean, nextExpiry, nil
}

func earlierNonZeroTime(a, b time.Time) time.Time {
	if a.IsZero() {
		return b
	}
	if b.IsZero() || a.Before(b) {
		return a
	}
	return b
}

func isValidDNSLabel(name string, maxLen int) bool {
	if len(name) == 0 || len(name) > maxLen {
		return false
	}
	if !isLowerAlnum(name[0]) || !isLowerAlnum(name[len(name)-1]) {
		return false
	}
	for i := 1; i < len(name)-1; i++ {
		c := name[i]
		if !isLowerAlnum(c) && c != '-' {
			return false
		}
	}
	return true
}
