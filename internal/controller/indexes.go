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
	"slices"

	"sigs.k8s.io/controller-runtime/pkg/client"

	v1 "github.com/scclabs/sshgw/api/v1alpha1"
)

const (
	indexRouteBackend              = "spec.rules.backendRefs.name"
	indexRouteParent               = "spec.parentRefs.gateway"
	indexRouteUsername             = "spec.rules.matches.username"
	indexRouteBackendNamespace     = "spec.rules.backendRefs.namespace"
	indexRouteAllBackendNamespaces = "spec.rules.backendRefs.allNamespaces"
	indexRouteAuthKeysConfigMap    = "spec.rules.authorizedKeysFrom.configMapRef"
	indexRouteAuthKeysSecret       = "spec.rules.authorizedKeysFrom.secretRef"
)

func backendKey(namespace, name string) string {
	return namespace + "/" + name
}

func routeBackendIndexFunc(obj client.Object) []string {
	route, ok := obj.(*v1.SSHRoute)
	if !ok || len(route.Spec.Rules) == 0 {
		return nil
	}
	keys := make([]string, 0, len(route.Spec.Rules))
	for i := range route.Spec.Rules {
		for _, ref := range route.Spec.Rules[i].BackendRefs {
			if ref.Name == "" {
				continue
			}
			k := backendKey(backendNamespace(route.Namespace, ref), ref.Name)
			if !slices.Contains(keys, k) {
				keys = append(keys, k)
			}
		}
	}
	return keys
}

func routeParentIndexFunc(gatewayNamespace string) client.IndexerFunc {
	return func(obj client.Object) []string {
		route, ok := obj.(*v1.SSHRoute)
		if !ok || len(route.Spec.ParentRefs) == 0 {
			return nil
		}
		keys := make([]string, 0, len(route.Spec.ParentRefs))
		for _, ref := range route.Spec.ParentRefs {
			gwKey := parentGateway(ref, gatewayNamespace)
			k := backendKey(gwKey.Namespace, gwKey.Name)
			if !slices.Contains(keys, k) {
				keys = append(keys, k)
			}
		}
		return keys
	}
}

func routeUsernameIndexFunc(obj client.Object) []string {
	route, ok := obj.(*v1.SSHRoute)
	if !ok || len(route.Spec.Rules) == 0 {
		return nil
	}
	keys := make([]string, 0, len(route.Spec.Rules))
	for i := range route.Spec.Rules {
		for _, m := range route.Spec.Rules[i].Matches {
			if m.Username != "" && !slices.Contains(keys, m.Username) {
				keys = append(keys, m.Username)
			}
		}
	}
	return keys
}

func routeBackendNamespaceIndexFunc(obj client.Object) []string {
	route, ok := obj.(*v1.SSHRoute)
	if !ok || len(route.Spec.Rules) == 0 {
		return nil
	}
	var keys []string
	for i := range route.Spec.Rules {
		for _, ref := range route.Spec.Rules[i].BackendRefs {
			bNS := backendNamespace(route.Namespace, ref)
			if bNS != route.Namespace && !slices.Contains(keys, bNS) {
				keys = append(keys, bNS)
			}
		}
	}
	return keys
}

func routeAllBackendNamespacesIndexFunc(obj client.Object) []string {
	route, ok := obj.(*v1.SSHRoute)
	if !ok || len(route.Spec.Rules) == 0 {
		return nil
	}
	var keys []string
	for i := range route.Spec.Rules {
		for _, ref := range route.Spec.Rules[i].BackendRefs {
			bNS := backendNamespace(route.Namespace, ref)
			if bNS != "" && !slices.Contains(keys, bNS) {
				keys = append(keys, bNS)
			}
		}
	}
	return keys
}

func routeAuthKeysConfigMapIndexFunc(obj client.Object) []string {
	route, ok := obj.(*v1.SSHRoute)
	if !ok || len(route.Spec.Rules) == 0 {
		return nil
	}
	var keys []string
	for i := range route.Spec.Rules {
		for _, src := range route.Spec.Rules[i].AuthorizedKeysFrom {
			if src.ConfigMapRef == nil || src.ConfigMapRef.Name == "" {
				continue
			}
			k := backendKey(route.Namespace, src.ConfigMapRef.Name)
			if !slices.Contains(keys, k) {
				keys = append(keys, k)
			}
		}
	}
	return keys
}

func routeAuthKeysSecretIndexFunc(obj client.Object) []string {
	route, ok := obj.(*v1.SSHRoute)
	if !ok || len(route.Spec.Rules) == 0 {
		return nil
	}
	var keys []string
	for i := range route.Spec.Rules {
		for _, src := range route.Spec.Rules[i].AuthorizedKeysFrom {
			if src.SecretRef == nil || src.SecretRef.Name == "" {
				continue
			}
			k := backendKey(route.Namespace, src.SecretRef.Name)
			if !slices.Contains(keys, k) {
				keys = append(keys, k)
			}
		}
	}
	return keys
}

// SetupIndexes registers field indexers on SSHRoute so watches and planners
// resolve backends, parent gateways, usernames, cross-namespace grants, and
// external authorized_keys sources in O(1).
func SetupIndexes(ctx context.Context, indexer client.FieldIndexer, gatewayNamespace string) error {
	indexes := []struct {
		field string
		fn    client.IndexerFunc
	}{
		{indexRouteBackend, routeBackendIndexFunc},
		{indexRouteParent, routeParentIndexFunc(gatewayNamespace)},
		{indexRouteUsername, routeUsernameIndexFunc},
		{indexRouteBackendNamespace, routeBackendNamespaceIndexFunc},
		{indexRouteAllBackendNamespaces, routeAllBackendNamespacesIndexFunc},
		{indexRouteAuthKeysConfigMap, routeAuthKeysConfigMapIndexFunc},
		{indexRouteAuthKeysSecret, routeAuthKeysSecretIndexFunc},
	}
	for _, idx := range indexes {
		if err := indexer.IndexField(ctx, &v1.SSHRoute{}, idx.field, idx.fn); err != nil {
			return err
		}
	}
	return nil
}
