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
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/scclabs/sshgw/internal/naming"
	"github.com/scclabs/sshgw/pkg/sshgateway"
)

const (
	rotateActionPrepare  = "prepare"
	rotateActionPromote  = "promote"
	rotateActionFinalize = "finalize"

	rotationPhasePrepared = "prepared"
	rotationPhasePromoted = "promoted"

	eventReasonIdentityCreated          = "IdentityKeyCreated"
	eventReasonIdentityPrepared         = "IdentityKeyPrepared"
	eventReasonIdentityPromoted         = "IdentityKeyPromoted"
	eventReasonIdentityFinalized        = "IdentityKeyFinalized"
	eventReasonIdentityRotationRejected = "IdentityKeyRotationRejected"

	// DefaultIdentityPromoteMinPreparedAge is the minimum time a prepared identity
	// key must propagate to backends (via kubelet volume sync / ConfigMap watch)
	// before promote switches the active signing key.
	DefaultIdentityPromoteMinPreparedAge = 2 * time.Minute
)

// identityPromoteMinPreparedAge and identityNow are package-level hooks for
// configuring or testing the minimum prepare-to-promote propagation window.
var (
	identityPromoteMinPreparedAge = DefaultIdentityPromoteMinPreparedAge
	identityNow                   = time.Now
)

// ErrCorruptIdentity indicates that the sshgw-identity Secret exists but is
// unusable (unexpected Secret type or missing/invalid active private key).
var ErrCorruptIdentity = errors.New("corrupt identity secret")

// identityMu serializes in-process sshgw-identity creation, backfill, and
// annotation-driven rotation across concurrent SSHGateway reconciles.
var identityMu sync.Mutex

// IdentityResult summarizes the gateway identity Secret state and any creation
// or rotation event produced while reconciling it.
type IdentityResult struct {
	Secret          *corev1.Secret
	ActivePublicKey ssh.PublicKey
	NextPublicKey   ssh.PublicKey
	EventReason     string
	EventMessage    string
	EventWarning    bool
}

// emitIdentitySecretEvent records any identity creation or rotation event on
// the sshgw-identity Secret itself rather than on an arbitrary SSHGateway.
func emitIdentitySecretEvent(recorder events.EventRecorder, idRes *IdentityResult) {
	if idRes == nil || idRes.Secret == nil || idRes.EventReason == "" {
		return
	}
	if idRes.EventWarning {
		emitWarningEvent(recorder, idRes.Secret, idRes.EventReason, eventActionReconcile, idRes.EventMessage)
		return
	}
	emitNormalEvent(recorder, idRes.Secret, idRes.EventReason, eventActionReconcile, idRes.EventMessage)
}

// ensureSSHIdentity returns the gateway identity Secret in namespace,
// generating its key pair once on first use, backfilling missing public key
// entries on legacy Secrets without touching private keys, and advancing any
// explicit annotation-triggered rotation step. Existing identity keys are never
// auto-regenerated. apiReader may be nil (falling back to c); when provided, it
// handles non-Opaque pre-existing Secrets and live rotation reads cleanly.
func ensureSSHIdentity(
	ctx context.Context,
	c client.Client,
	apiReader client.Reader,
	namespace string,
) (*IdentityResult, error) {
	identityMu.Lock()
	defer identityMu.Unlock()

	key := types.NamespacedName{Namespace: namespace, Name: naming.SSHIdentitySecretName}
	existing, found, err := fetchIdentitySecret(ctx, c, apiReader, key)
	if err != nil {
		return nil, err
	}
	var (
		res *IdentityResult
	)
	if !found {
		res, err = createSSHIdentity(ctx, c, apiReader, namespace)
	} else {
		res, err = reconcileExistingIdentity(ctx, c, apiReader, key, existing)
	}
	if err != nil {
		return res, err
	}
	if res != nil && res.Secret != nil {
		if cmErr := ensureTrustedKeysConfigMap(ctx, c, apiReader, namespace, res.Secret); cmErr != nil {
			return nil, cmErr
		}
	}
	return res, nil
}

func reconcileExistingIdentity(
	ctx context.Context,
	c client.Client,
	apiReader client.Reader,
	key types.NamespacedName,
	existing *corev1.Secret,
) (*IdentityResult, error) {
	if err := validateIdentitySecretType(existing); err != nil {
		return nil, err
	}

	if action := strings.TrimSpace(existing.Annotations[naming.AnnotationRotateIdentity]); action != "" {
		var err error
		existing, err = getLiveIdentitySecret(ctx, apiReader, key, existing)
		if err != nil {
			return nil, err
		}
		if err := validateIdentitySecretType(existing); err != nil {
			return nil, err
		}
		if action = strings.TrimSpace(existing.Annotations[naming.AnnotationRotateIdentity]); action != "" {
			return reconcileIdentityRotation(ctx, c, existing, action)
		}
	}

	active, err := activeIdentityPublicKey(existing)
	if err != nil {
		return nil, invalidActiveIdentityKeyErr(err)
	}
	if needsIdentityBackfill(existing) {
		existing, err = getLiveIdentitySecret(ctx, apiReader, key, existing)
		if err != nil {
			return nil, err
		}
		if err := validateIdentitySecretType(existing); err != nil {
			return nil, err
		}
		active, err = activeIdentityPublicKey(existing)
		if err != nil {
			return nil, invalidActiveIdentityKeyErr(err)
		}
		if needsIdentityBackfill(existing) {
			existing, err = backfillIdentityPublicKeys(ctx, c, existing, active)
			if err != nil {
				return nil, err
			}
		}
	}

	return &IdentityResult{
		Secret:          existing,
		ActivePublicKey: active,
		NextPublicKey:   nextIdentityPublicKey(existing),
	}, nil
}

func validateIdentitySecretType(sec *corev1.Secret) error {
	if sec == nil {
		return fmt.Errorf("%w: identity Secret %q is nil", ErrCorruptIdentity, naming.SSHIdentitySecretName)
	}
	if sec.Type != "" && sec.Type != corev1.SecretTypeOpaque {
		return fmt.Errorf("%w: identity Secret %q must have type %q, got %q",
			ErrCorruptIdentity, naming.SSHIdentitySecretName, corev1.SecretTypeOpaque, sec.Type)
	}
	return nil
}

func fetchSecretWithFallback(
	ctx context.Context,
	r client.Reader,
	apiReader client.Reader,
	key types.NamespacedName,
) (*corev1.Secret, bool, error) {
	existing := &corev1.Secret{}
	err := r.Get(ctx, key, existing)
	if err == nil {
		return existing, true, nil
	}
	if !apierrors.IsNotFound(err) {
		return nil, false, err
	}
	if apiReader == nil {
		return nil, false, nil
	}
	if liveErr := apiReader.Get(ctx, key, existing); liveErr != nil {
		if apierrors.IsNotFound(liveErr) {
			return nil, false, nil
		}
		return nil, false, liveErr
	}
	return existing, true, nil
}

func fetchIdentitySecret(
	ctx context.Context,
	c client.Client,
	apiReader client.Reader,
	key types.NamespacedName,
) (*corev1.Secret, bool, error) {
	return fetchSecretWithFallback(ctx, c, apiReader, key)
}

func getLiveIdentitySecret(
	ctx context.Context,
	apiReader client.Reader,
	key types.NamespacedName,
	fallback *corev1.Secret,
) (*corev1.Secret, error) {
	if apiReader == nil {
		return fallback, nil
	}
	live := &corev1.Secret{}
	if err := apiReader.Get(ctx, key, live); err != nil {
		return nil, err
	}
	return live, nil
}

func createSSHIdentity(
	ctx context.Context,
	c client.Client,
	apiReader client.Reader,
	namespace string,
) (*IdentityResult, error) {
	priv, pubLine, err := sshgateway.GenerateEd25519()
	if err != nil {
		return nil, err
	}
	pub, err := sshgateway.ParsePublicKey(pubLine)
	if err != nil {
		return nil, err
	}
	pubBytes := []byte(pubLine + "\n")
	s := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: namespace,
			Name:      naming.SSHIdentitySecretName,
			Labels: map[string]string{
				naming.LabelManagedBy: naming.ManagedBy,
				naming.LabelComponent: naming.ComponentSSHGateway,
			},
		},
		Type: corev1.SecretTypeOpaque,
		Data: map[string][]byte{
			sshgateway.SSHIdentityPrivateKeyKey:     priv,
			sshgateway.SSHIdentityPublicKeyKey:      pubBytes,
			sshgateway.SSHIdentityAuthorizedKeysKey: slices.Clone(pubBytes),
		},
	}
	if err := c.Create(ctx, s); err != nil {
		if apierrors.IsAlreadyExists(err) {
			// Another reconcile created it first: run the same type, rotation,
			// and public-key backfill checks against the live Secret.
			reader := client.Reader(c)
			if apiReader != nil {
				reader = apiReader
			}
			existing := &corev1.Secret{}
			key := types.NamespacedName{Namespace: namespace, Name: naming.SSHIdentitySecretName}
			if getErr := reader.Get(ctx, key, existing); getErr != nil {
				return nil, getErr
			}
			return reconcileExistingIdentity(ctx, c, apiReader, key, existing)
		}
		return nil, err
	}
	return &IdentityResult{
		Secret:          s,
		ActivePublicKey: pub,
		EventReason:     eventReasonIdentityCreated,
		EventMessage:    fmt.Sprintf("Created gateway SSH identity Secret %q", naming.SSHIdentitySecretName),
	}, nil
}

func needsIdentityBackfill(sec *corev1.Secret) bool {
	return len(sec.Data[sshgateway.SSHIdentityPublicKeyKey]) == 0 ||
		len(sec.Data[sshgateway.SSHIdentityAuthorizedKeysKey]) == 0
}

func backfillIdentityPublicKeys(
	ctx context.Context,
	c client.Client,
	existing *corev1.Secret,
	active ssh.PublicKey,
) (*corev1.Secret, error) {
	updated := existing.DeepCopy()
	if updated.Data == nil {
		updated.Data = map[string][]byte{}
	}
	curPubLine := sshgateway.AuthorizedKeyLine(active)
	if len(updated.Data[sshgateway.SSHIdentityPublicKeyKey]) == 0 {
		updated.Data[sshgateway.SSHIdentityPublicKeyKey] = []byte(curPubLine + "\n")
	}
	if len(updated.Data[sshgateway.SSHIdentityAuthorizedKeysKey]) == 0 {
		var nextLine, prevLine string
		if nextPub := nextIdentityPublicKey(updated); nextPub != nil {
			nextLine = sshgateway.AuthorizedKeyLine(nextPub)
		}
		if prevPub := prevIdentityPublicKey(updated); prevPub != nil {
			prevLine = sshgateway.AuthorizedKeyLine(prevPub)
		}
		updated.Data[sshgateway.SSHIdentityAuthorizedKeysKey] = []byte(joinAuthorizedKeys(curPubLine, nextLine, prevLine))
	}
	if err := patchIdentitySecret(ctx, c, existing, updated); err != nil {
		return nil, err
	}
	return updated, nil
}

func hasPreviousRotation(sec *corev1.Secret) bool {
	return sec.Annotations[naming.AnnotationIdentityRotationPhase] == rotationPhasePromoted ||
		len(sec.Data[sshgateway.SSHIdentityPrevPrivateKeyKey]) > 0 ||
		len(sec.Data[sshgateway.SSHIdentityPrevPublicKeyKey]) > 0
}

func reconcileIdentityRotation(
	ctx context.Context,
	c client.Client,
	existing *corev1.Secret,
	action string,
) (*IdentityResult, error) {
	switch action {
	case rotateActionPrepare:
		return prepareIdentityRotation(ctx, c, existing)
	case rotateActionPromote:
		return promoteIdentityRotation(ctx, c, existing)
	case rotateActionFinalize:
		return finalizeIdentityRotation(ctx, c, existing)
	default:
		return rejectIdentityRotation(ctx, c, existing, fmt.Sprintf("Unsupported identity rotation action %q", action))
	}
}

func prepareIdentityRotation(ctx context.Context, c client.Client, existing *corev1.Secret) (*IdentityResult, error) {
	if hasPreviousRotation(existing) {
		return rejectIdentityRotation(ctx, c, existing,
			"Cannot prepare identity rotation: previous rotation must be finalized first")
	}
	updated := existing.DeepCopy()
	if updated.Data == nil {
		updated.Data = map[string][]byte{}
	}
	curPub, err := activeIdentityPublicKey(updated)
	if err != nil {
		return rejectIdentityRotation(ctx, c, existing,
			fmt.Sprintf("Cannot prepare identity rotation: active key is invalid (%v)", err))
	}
	curPubLine := sshgateway.AuthorizedKeyLine(curPub)
	if len(updated.Data[sshgateway.SSHIdentityPublicKeyKey]) == 0 {
		updated.Data[sshgateway.SSHIdentityPublicKeyKey] = []byte(curPubLine + "\n")
	}

	var (
		nextPub     ssh.PublicKey
		nextPubLine string
	)
	if len(updated.Data[sshgateway.SSHIdentityNextPrivateKeyKey]) == 0 {
		nextPriv, genPubLine, genErr := sshgateway.GenerateEd25519()
		if genErr != nil {
			return nil, genErr
		}
		parsed, parseErr := sshgateway.ParsePublicKey(genPubLine)
		if parseErr != nil {
			return nil, parseErr
		}
		nextPub = parsed
		nextPubLine = genPubLine
		updated.Data[sshgateway.SSHIdentityNextPrivateKeyKey] = nextPriv
		updated.Data[sshgateway.SSHIdentityNextPublicKeyKey] = []byte(nextPubLine + "\n")
	} else {
		parsed, parseErr := sshgateway.PublicKeyOf(updated.Data[sshgateway.SSHIdentityNextPrivateKeyKey])
		if parseErr != nil {
			return rejectIdentityRotation(ctx, c, existing,
				fmt.Sprintf("Cannot prepare identity rotation: existing next key is invalid (%v)", parseErr))
		}
		nextPub = parsed
		nextPubLine = sshgateway.AuthorizedKeyLine(nextPub)
		updated.Data[sshgateway.SSHIdentityNextPublicKeyKey] = []byte(nextPubLine + "\n")
	}

	updated.Data[sshgateway.SSHIdentityAuthorizedKeysKey] = []byte(joinAuthorizedKeys(curPubLine, nextPubLine))
	if updated.Annotations == nil {
		updated.Annotations = map[string]string{}
	}
	updated.Annotations[naming.AnnotationIdentityRotationPhase] = rotationPhasePrepared
	updated.Annotations[naming.AnnotationIdentityPreparedAt] = identityNow().UTC().Format(time.RFC3339)
	delete(updated.Annotations, naming.AnnotationRotateIdentity)

	if err := patchIdentitySecret(ctx, c, existing, updated); err != nil {
		return nil, err
	}
	return &IdentityResult{
		Secret:          updated,
		ActivePublicKey: curPub,
		NextPublicKey:   nextPub,
		EventReason:     eventReasonIdentityPrepared,
		EventMessage:    fmt.Sprintf("Prepared next SSH identity key %s", sshgateway.FingerprintSHA256(nextPub)),
	}, nil
}

func promoteIdentityRotation(ctx context.Context, c client.Client, existing *corev1.Secret) (*IdentityResult, error) {
	if hasPreviousRotation(existing) {
		return rejectIdentityRotation(ctx, c, existing,
			"Cannot promote identity rotation: previous rotation must be finalized first")
	}
	if existing.Annotations[naming.AnnotationIdentityRotationPhase] != rotationPhasePrepared {
		return rejectIdentityRotation(ctx, c, existing,
			"Cannot promote identity rotation: rotation must be prepared first")
	}
	if identityPromoteMinPreparedAge > 0 {
		preparedAtRaw := strings.TrimSpace(existing.Annotations[naming.AnnotationIdentityPreparedAt])
		if preparedAtRaw == "" {
			return rejectIdentityRotation(ctx, c, existing,
				"Cannot promote identity rotation: missing prepared-at timestamp; re-run prepare first")
		}
		preparedAt, parseErr := time.Parse(time.RFC3339, preparedAtRaw)
		if parseErr != nil {
			return rejectIdentityRotation(ctx, c, existing,
				fmt.Sprintf("Cannot promote identity rotation: invalid prepared-at timestamp %q", preparedAtRaw))
		}
		if elapsed := identityNow().UTC().Sub(preparedAt); elapsed < identityPromoteMinPreparedAge {
			return rejectIdentityRotation(ctx, c, existing,
				fmt.Sprintf("Cannot promote identity rotation: prepared key must propagate for at least %s (elapsed %s)",
					identityPromoteMinPreparedAge, elapsed.Round(time.Second)))
		}
	}
	updated := existing.DeepCopy()
	if updated.Data == nil {
		updated.Data = map[string][]byte{}
	}
	nextPriv := updated.Data[sshgateway.SSHIdentityNextPrivateKeyKey]
	nextPubRaw := updated.Data[sshgateway.SSHIdentityNextPublicKeyKey]
	if len(nextPriv) == 0 || len(nextPubRaw) == 0 {
		return rejectIdentityRotation(ctx, c, existing,
			"Cannot promote identity rotation: staged next key is missing")
	}
	nextPrivPub, err := sshgateway.PublicKeyOf(nextPriv)
	if err != nil {
		return rejectIdentityRotation(ctx, c, existing,
			fmt.Sprintf("Cannot promote identity rotation: staged next private key is invalid (%v)", err))
	}
	nextPub, err := sshgateway.ParsePublicKey(string(nextPubRaw))
	if err != nil {
		return rejectIdentityRotation(ctx, c, existing,
			fmt.Sprintf("Cannot promote identity rotation: staged next public key is invalid (%v)", err))
	}
	if !bytes.Equal(nextPrivPub.Marshal(), nextPub.Marshal()) {
		return rejectIdentityRotation(ctx, c, existing,
			"Cannot promote identity rotation: staged next private and public keys do not match")
	}

	var curPubLine string
	if curPub, curErr := activeIdentityPublicKey(updated); curErr == nil {
		curPubLine = sshgateway.AuthorizedKeyLine(curPub)
	}
	if curPriv := updated.Data[sshgateway.SSHIdentityPrivateKeyKey]; len(curPriv) > 0 {
		updated.Data[sshgateway.SSHIdentityPrevPrivateKeyKey] = slices.Clone(curPriv)
	}
	if curPubLine != "" {
		updated.Data[sshgateway.SSHIdentityPrevPublicKeyKey] = []byte(curPubLine + "\n")
	}

	nextPubLine := sshgateway.AuthorizedKeyLine(nextPub)
	updated.Data[sshgateway.SSHIdentityPrivateKeyKey] = slices.Clone(nextPriv)
	updated.Data[sshgateway.SSHIdentityPublicKeyKey] = []byte(nextPubLine + "\n")
	delete(updated.Data, sshgateway.SSHIdentityNextPrivateKeyKey)
	delete(updated.Data, sshgateway.SSHIdentityNextPublicKeyKey)
	updated.Data[sshgateway.SSHIdentityAuthorizedKeysKey] = []byte(joinAuthorizedKeys(nextPubLine, curPubLine))

	if updated.Annotations == nil {
		updated.Annotations = map[string]string{}
	}
	updated.Annotations[naming.AnnotationIdentityRotationPhase] = rotationPhasePromoted
	delete(updated.Annotations, naming.AnnotationRotateIdentity)

	if err := patchIdentitySecret(ctx, c, existing, updated); err != nil {
		return nil, err
	}
	return &IdentityResult{
		Secret:          updated,
		ActivePublicKey: nextPub,
		EventReason:     eventReasonIdentityPromoted,
		EventMessage:    fmt.Sprintf("Promoted SSH identity key %s to active", sshgateway.FingerprintSHA256(nextPub)),
	}, nil
}

func finalizeIdentityRotation(ctx context.Context, c client.Client, existing *corev1.Secret) (*IdentityResult, error) {
	updated := existing.DeepCopy()
	if updated.Data == nil {
		updated.Data = map[string][]byte{}
	}
	curPub, err := activeIdentityPublicKey(updated)
	if err != nil {
		return rejectIdentityRotation(ctx, c, existing,
			fmt.Sprintf("Cannot finalize identity rotation: active key is invalid (%v)", err))
	}
	curPubLine := sshgateway.AuthorizedKeyLine(curPub)
	delete(updated.Data, sshgateway.SSHIdentityPrevPrivateKeyKey)
	delete(updated.Data, sshgateway.SSHIdentityPrevPublicKeyKey)
	delete(updated.Data, sshgateway.SSHIdentityNextPrivateKeyKey)
	delete(updated.Data, sshgateway.SSHIdentityNextPublicKeyKey)
	updated.Data[sshgateway.SSHIdentityPublicKeyKey] = []byte(curPubLine + "\n")
	updated.Data[sshgateway.SSHIdentityAuthorizedKeysKey] = []byte(curPubLine + "\n")

	delete(updated.Annotations, naming.AnnotationIdentityRotationPhase)
	delete(updated.Annotations, naming.AnnotationIdentityPreparedAt)
	delete(updated.Annotations, naming.AnnotationRotateIdentity)
	if len(updated.Annotations) == 0 {
		updated.Annotations = nil
	}

	if err := patchIdentitySecret(ctx, c, existing, updated); err != nil {
		return nil, err
	}
	return &IdentityResult{
		Secret:          updated,
		ActivePublicKey: curPub,
		EventReason:     eventReasonIdentityFinalized,
		EventMessage:    fmt.Sprintf("Finalized SSH identity rotation on key %s", sshgateway.FingerprintSHA256(curPub)),
	}, nil
}

func rejectIdentityRotation(
	ctx context.Context,
	c client.Client,
	existing *corev1.Secret,
	message string,
) (*IdentityResult, error) {
	updated := existing.DeepCopy()
	delete(updated.Annotations, naming.AnnotationRotateIdentity)
	if len(updated.Annotations) == 0 {
		updated.Annotations = nil
	}
	if err := patchIdentitySecret(ctx, c, existing, updated); err != nil {
		return nil, err
	}
	active, activeErr := activeIdentityPublicKey(updated)
	res := &IdentityResult{
		Secret:          updated,
		ActivePublicKey: active,
		NextPublicKey:   nextIdentityPublicKey(updated),
		EventReason:     eventReasonIdentityRotationRejected,
		EventMessage:    message,
		EventWarning:    true,
	}
	if activeErr != nil {
		return res, invalidActiveIdentityKeyErr(activeErr)
	}
	return res, nil
}

func patchIdentitySecret(ctx context.Context, c client.Client, existing, updated *corev1.Secret) error {
	return c.Patch(ctx, updated, client.MergeFromWithOptions(existing, client.MergeFromWithOptimisticLock{}))
}

// ensureTrustedKeysConfigMap projects only the non-sensitive public keys
// (ssh-publickey and authorized-publickeys) from Secret/sshgw-identity into
// ConfigMap/sshgw-trusted-keys so external controllers (such as devbox) never
// need RBAC to read the private-key Secret.
func ensureTrustedKeysConfigMap(
	ctx context.Context,
	c client.Client,
	apiReader client.Reader,
	namespace string,
	identitySecret *corev1.Secret,
) error {
	pubKey := string(identitySecret.Data[sshgateway.SSHIdentityPublicKeyKey])
	authKeys := string(identitySecret.Data[sshgateway.SSHIdentityAuthorizedKeysKey])
	if pubKey == "" && authKeys == "" {
		return nil
	}
	desiredData := map[string]string{
		sshgateway.SSHIdentityPublicKeyKey:      pubKey,
		sshgateway.SSHIdentityAuthorizedKeysKey: authKeys,
	}
	desiredLabels := map[string]string{
		naming.LabelManagedBy: naming.ManagedBy,
		naming.LabelComponent: naming.ComponentSSHGateway,
	}

	key := types.NamespacedName{Namespace: namespace, Name: naming.SSHIdentityTrustedKeysConfigMapName}
	existing := &corev1.ConfigMap{}
	err := c.Get(ctx, key, existing)
	if apierrors.IsNotFound(err) && apiReader != nil {
		err = apiReader.Get(ctx, key, existing)
	}
	if apierrors.IsNotFound(err) {
		cm := &corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: namespace,
				Name:      naming.SSHIdentityTrustedKeysConfigMapName,
				Labels:    desiredLabels,
			},
			Data: desiredData,
		}
		if createErr := c.Create(ctx, cm); createErr != nil && !apierrors.IsAlreadyExists(createErr) {
			return createErr
		}
		return nil
	}
	if err != nil {
		return err
	}

	if existing.Data[sshgateway.SSHIdentityPublicKeyKey] == pubKey &&
		existing.Data[sshgateway.SSHIdentityAuthorizedKeysKey] == authKeys &&
		len(existing.Data) == len(desiredData) &&
		existing.Labels[naming.LabelManagedBy] == naming.ManagedBy &&
		existing.Labels[naming.LabelComponent] == naming.ComponentSSHGateway {
		return nil
	}

	updated := existing.DeepCopy()
	if updated.Labels == nil {
		updated.Labels = map[string]string{}
	}
	updated.Labels[naming.LabelManagedBy] = naming.ManagedBy
	updated.Labels[naming.LabelComponent] = naming.ComponentSSHGateway
	updated.Data = desiredData
	return c.Patch(ctx, updated, client.MergeFromWithOptions(existing, client.MergeFromWithOptimisticLock{}))
}

func invalidActiveIdentityKeyErr(err error) error {
	return fmt.Errorf("%w: identity Secret %q has invalid active key: %w", ErrCorruptIdentity, naming.SSHIdentitySecretName, err)
}

func activeIdentityPublicKey(sec *corev1.Secret) (ssh.PublicKey, error) {
	if sec == nil {
		return nil, errors.New("identity Secret is nil")
	}
	if len(sec.Data[sshgateway.SSHIdentityPrivateKeyKey]) == 0 {
		return nil, fmt.Errorf("identity Secret is missing %q", sshgateway.SSHIdentityPrivateKeyKey)
	}
	return sshgateway.PublicKeyOf(sec.Data[sshgateway.SSHIdentityPrivateKeyKey])
}

func nextIdentityPublicKey(sec *corev1.Secret) ssh.PublicKey {
	return secondaryIdentityPublicKey(
		sec,
		sshgateway.SSHIdentityNextPublicKeyKey,
		sshgateway.SSHIdentityNextPrivateKeyKey,
	)
}

func prevIdentityPublicKey(sec *corev1.Secret) ssh.PublicKey {
	return secondaryIdentityPublicKey(
		sec,
		sshgateway.SSHIdentityPrevPublicKeyKey,
		sshgateway.SSHIdentityPrevPrivateKeyKey,
	)
}

func secondaryIdentityPublicKey(sec *corev1.Secret, pubKey, privKey string) ssh.PublicKey {
	if sec == nil {
		return nil
	}
	if len(sec.Data[pubKey]) > 0 {
		if pub, err := sshgateway.ParsePublicKey(string(sec.Data[pubKey])); err == nil {
			return pub
		}
	}
	if len(sec.Data[privKey]) > 0 {
		if pub, err := sshgateway.PublicKeyOf(sec.Data[privKey]); err == nil {
			return pub
		}
	}
	return nil
}

func joinAuthorizedKeys(lines ...string) string {
	var (
		b    strings.Builder
		seen []string
	)
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || slices.Contains(seen, trimmed) {
			continue
		}
		seen = append(seen, trimmed)
		b.WriteString(trimmed)
		b.WriteByte('\n')
	}
	return b.String()
}
