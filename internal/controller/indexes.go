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
	indexRouteBackend  = "spec.rules.backendRefs.name"
	indexRouteParent   = "spec.parentRefs.gateway"
	indexRouteUsername = "spec.rules.matches.username"
)

func backendKey(namespace, name string) string {
	return namespace + "/" + name
}

func routeBackendIndexFunc(obj client.Object) []string {
	route, ok := obj.(*v1.SSHRoute)
	if !ok {
		return nil
	}
	var keys []string
	for _, rule := range route.Spec.Rules {
		for _, ref := range rule.BackendRefs {
			k := backendKey(route.Namespace, ref.Name)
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
		if !ok {
			return nil
		}
		var keys []string
		for _, ref := range route.Spec.ParentRefs {
			k := parentGateway(ref, gatewayNamespace).String()
			if !slices.Contains(keys, k) {
				keys = append(keys, k)
			}
		}
		return keys
	}
}

func routeUsernameIndexFunc(obj client.Object) []string {
	route, ok := obj.(*v1.SSHRoute)
	if !ok {
		return nil
	}
	var keys []string
	for _, rule := range route.Spec.Rules {
		for _, m := range rule.Matches {
			if m.Username != "" && !slices.Contains(keys, m.Username) {
				keys = append(keys, m.Username)
			}
		}
	}
	return keys
}

// SetupIndexes registers field indexers on SSHRoute so watches and planners
// resolve backends, parent gateways, and username collisions in O(1).
func SetupIndexes(ctx context.Context, indexer client.FieldIndexer, gatewayNamespace string) error {
	if err := indexer.IndexField(ctx, &v1.SSHRoute{}, indexRouteBackend, routeBackendIndexFunc); err != nil {
		return err
	}
	if err := indexer.IndexField(
		ctx, &v1.SSHRoute{}, indexRouteParent, routeParentIndexFunc(gatewayNamespace),
	); err != nil {
		return err
	}
	return indexer.IndexField(ctx, &v1.SSHRoute{}, indexRouteUsername, routeUsernameIndexFunc)
}
