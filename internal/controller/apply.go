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
	"encoding/json"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// fieldOwner is the field manager of the objects this operator applies.
const fieldOwner = client.FieldOwner("sshgw")

// apply server-side applies obj (typed or unstructured) as the operator's field
// owner and decodes the server-returned state directly back into obj, avoiding
// a follow-up cached Get that can observe stale or NotFound state.
func apply(ctx context.Context, c client.Client, obj client.Object) error {
	u := &unstructured.Unstructured{}
	if uo, ok := obj.(*unstructured.Unstructured); ok {
		u = uo.DeepCopy()
	} else {
		m, err := runtime.DefaultUnstructuredConverter.ToUnstructured(obj)
		if err != nil {
			return err
		}
		u.Object = m
		gvk, err := c.GroupVersionKindFor(obj)
		if err != nil {
			return err
		}
		u.SetGroupVersionKind(gvk)
	}
	unstructured.RemoveNestedField(u.Object, "metadata", "creationTimestamp")
	unstructured.RemoveNestedField(u.Object, "status")
	data, err := json.Marshal(u.Object)
	if err != nil {
		return err
	}
	return c.Patch(ctx, obj, client.RawPatch(types.ApplyPatchType, data), fieldOwner, client.ForceOwnership)
}

// deleteOwnedIfExists fetches obj by its namespace/name and deletes it if it
// exists and is controlled by owner.
func deleteOwnedIfExists(ctx context.Context, c client.Client, owner metav1.Object, obj client.Object) error {
	if err := c.Get(ctx, client.ObjectKeyFromObject(obj), obj); err != nil {
		return client.IgnoreNotFound(err)
	}
	if !metav1.IsControlledBy(obj, owner) {
		return nil
	}
	return client.IgnoreNotFound(c.Delete(ctx, obj))
}

// upsertConfigMap creates desired when existing is nil, or updates it directly
// using existing's ResourceVersion, avoiding SSA ToUnstructured reflection on
// large shard ConfigMaps. existing is never mutated (safe with UnsafeDisableDeepCopy).
// On AlreadyExists when existing is nil, the error is returned so the caller
// requeues and verifies ownership before overwriting any pre-existing ConfigMap.
func upsertConfigMap(ctx context.Context, c client.Client, existing, desired *corev1.ConfigMap) error {
	if existing == nil {
		return c.Create(ctx, desired)
	}
	desired.ResourceVersion = existing.ResourceVersion
	err := c.Update(ctx, desired)
	if apierrors.IsNotFound(err) {
		desired.ResourceVersion = ""
		return c.Create(ctx, desired)
	}
	return err
}
