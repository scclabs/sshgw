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

	"golang.org/x/crypto/ssh"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/scclabs/sshgw/internal/naming"
	"github.com/scclabs/sshgw/pkg/sshgateway"
)

// Keys of the platform identity Secret. The gateway logs in to backends with
// the private key; backends accept the public keys listed in authorized-publickeys.
const (
	sshPrivateKeyKey = sshgateway.SSHIdentityPrivateKeyKey
	sshPublicKeyKey  = sshgateway.SSHIdentityPublicKeyKey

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
)

// IdentityResult summarizes the platform identity Secret state and any
// creation or rotation event produced while reconciling it.
type IdentityResult struct {
	Secret          *corev1.Secret
	ActivePublicKey ssh.PublicKey
	NextPublicKey   ssh.PublicKey
	EventReason     string
	EventMessage    string
	EventWarning    bool
}

// ensureSSHIdentity returns the platform identity Secret in namespace,
// generating its key pair once on first use and advancing any explicit
// annotation-triggered rotation step. Existing identity keys are never
// auto-regenerated.
func ensureSSHIdentity(ctx context.Context, c client.Client, namespace string) (*IdentityResult, error) {
	key := types.NamespacedName{Namespace: namespace, Name: naming.SSHIdentitySecretName}
	existing := &corev1.Secret{}
	err := c.Get(ctx, key, existing)
	if err != nil {
		if apierrors.IsNotFound(err) {
			return createSSHIdentity(ctx, c, namespace)
		}
		return nil, err
	}

	action := strings.TrimSpace(existing.Annotations[naming.AnnotationRotateIdentity])
	if action != "" {
		return reconcileIdentityRotation(ctx, c, existing, action)
	}

	active, next := identityPublicKeys(existing)
	return &IdentityResult{
		Secret:          existing,
		ActivePublicKey: active,
		NextPublicKey:   next,
	}, nil
}

func createSSHIdentity(ctx context.Context, c client.Client, namespace string) (*IdentityResult, error) {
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
			sshPrivateKeyKey:                        priv,
			sshPublicKeyKey:                         pubBytes,
			sshgateway.SSHIdentityAuthorizedKeysKey: slices.Clone(pubBytes),
		},
	}
	if err := c.Create(ctx, s); err != nil {
		if apierrors.IsAlreadyExists(err) {
			// Another reconcile created it first: its keys are the ones in use.
			existing := &corev1.Secret{}
			key := types.NamespacedName{Namespace: namespace, Name: naming.SSHIdentitySecretName}
			if getErr := c.Get(ctx, key, existing); getErr != nil {
				return nil, getErr
			}
			active, next := identityPublicKeys(existing)
			return &IdentityResult{
				Secret:          existing,
				ActivePublicKey: active,
				NextPublicKey:   next,
			}, nil
		}
		return nil, err
	}
	return &IdentityResult{
		Secret:          s,
		ActivePublicKey: pub,
		EventReason:     eventReasonIdentityCreated,
		EventMessage:    fmt.Sprintf("Created platform SSH identity Secret %q", naming.SSHIdentitySecretName),
	}, nil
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
	if existing.Annotations[naming.AnnotationIdentityRotationPhase] == rotationPhasePromoted ||
		len(existing.Data[sshgateway.SSHIdentityPrevPrivateKeyKey]) > 0 ||
		len(existing.Data[sshgateway.SSHIdentityPrevPublicKeyKey]) > 0 {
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
	if len(updated.Data[sshPublicKeyKey]) == 0 {
		updated.Data[sshPublicKeyKey] = []byte(curPubLine + "\n")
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
	delete(updated.Annotations, naming.AnnotationRotateIdentity)

	if err := c.Update(ctx, updated); err != nil {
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
	if curPriv := updated.Data[sshPrivateKeyKey]; len(curPriv) > 0 {
		updated.Data[sshgateway.SSHIdentityPrevPrivateKeyKey] = slices.Clone(curPriv)
	}
	if curPubLine != "" {
		updated.Data[sshgateway.SSHIdentityPrevPublicKeyKey] = []byte(curPubLine + "\n")
	}

	nextPubLine := sshgateway.AuthorizedKeyLine(nextPub)
	updated.Data[sshPrivateKeyKey] = slices.Clone(nextPriv)
	updated.Data[sshPublicKeyKey] = []byte(nextPubLine + "\n")
	delete(updated.Data, sshgateway.SSHIdentityNextPrivateKeyKey)
	delete(updated.Data, sshgateway.SSHIdentityNextPublicKeyKey)
	updated.Data[sshgateway.SSHIdentityAuthorizedKeysKey] = []byte(joinAuthorizedKeys(nextPubLine, curPubLine))

	if updated.Annotations == nil {
		updated.Annotations = map[string]string{}
	}
	updated.Annotations[naming.AnnotationIdentityRotationPhase] = rotationPhasePromoted
	delete(updated.Annotations, naming.AnnotationRotateIdentity)

	if err := c.Update(ctx, updated); err != nil {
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
	updated.Data[sshgateway.SSHIdentityAuthorizedKeysKey] = []byte(curPubLine + "\n")

	delete(updated.Annotations, naming.AnnotationIdentityRotationPhase)
	delete(updated.Annotations, naming.AnnotationRotateIdentity)
	if len(updated.Annotations) == 0 {
		updated.Annotations = nil
	}

	if err := c.Update(ctx, updated); err != nil {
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
	if err := c.Update(ctx, updated); err != nil {
		return nil, err
	}
	active, next := identityPublicKeys(updated)
	return &IdentityResult{
		Secret:          updated,
		ActivePublicKey: active,
		NextPublicKey:   next,
		EventReason:     eventReasonIdentityRotationRejected,
		EventMessage:    message,
		EventWarning:    true,
	}, nil
}

func identityPublicKeys(sec *corev1.Secret) (ssh.PublicKey, ssh.PublicKey) {
	active, _ := activeIdentityPublicKey(sec)
	return active, nextIdentityPublicKey(sec)
}

func activeIdentityPublicKey(sec *corev1.Secret) (ssh.PublicKey, error) {
	if sec == nil {
		return nil, errors.New("identity Secret is nil")
	}
	if len(sec.Data[sshPrivateKeyKey]) > 0 {
		return sshgateway.PublicKeyOf(sec.Data[sshPrivateKeyKey])
	}
	if len(sec.Data[sshPublicKeyKey]) > 0 {
		return sshgateway.ParsePublicKey(string(sec.Data[sshPublicKeyKey]))
	}
	return nil, errors.New("identity Secret has no active key")
}

func nextIdentityPublicKey(sec *corev1.Secret) ssh.PublicKey {
	if sec == nil {
		return nil
	}
	if len(sec.Data[sshgateway.SSHIdentityNextPublicKeyKey]) > 0 {
		if pub, err := sshgateway.ParsePublicKey(string(sec.Data[sshgateway.SSHIdentityNextPublicKeyKey])); err == nil {
			return pub
		}
	}
	if len(sec.Data[sshgateway.SSHIdentityNextPrivateKeyKey]) > 0 {
		if pub, err := sshgateway.PublicKeyOf(sec.Data[sshgateway.SSHIdentityNextPrivateKeyKey]); err == nil {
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
