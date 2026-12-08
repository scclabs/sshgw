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

package main

import (
	"testing"

	autoscalingv1 "k8s.io/api/autoscaling/v1"

	"github.com/scclabs/sshgw/pkg/sshgateway"
)

func TestNewManagerSchemeRecognizesScale(t *testing.T) {
	s := newManagerScheme()
	gvk := autoscalingv1.SchemeGroupVersion.WithKind("Scale")
	if !s.Recognizes(gvk) {
		t.Fatalf("newManagerScheme() does not recognize %v", gvk)
	}
}

func TestIsUnpinnedGatewayImage(t *testing.T) {
	if sshgateway.DefaultGatewayImage != "ghcr.io/scclabs/sshgw:0.6.4" {
		t.Fatalf("DefaultGatewayImage = %q, want ghcr.io/scclabs/sshgw:0.6.4", sshgateway.DefaultGatewayImage)
	}
	if isUnpinnedGatewayImage(sshgateway.DefaultGatewayImage) {
		t.Fatalf("DefaultGatewayImage %q must be pinned", sshgateway.DefaultGatewayImage)
	}

	cases := []struct {
		image string
		want  bool
	}{
		{image: "ghcr.io/scclabs/sshgw:0.6.4", want: false},
		{image: "localhost:5000/scclabs/sshgw:v1.2.3", want: false},
		{image: "ghcr.io/scclabs/sshgw@sha256:abcdef0123456789", want: false},
		{image: "ghcr.io/scclabs/sshgw:latest", want: true},
		{image: "ghcr.io/scclabs/sshgw", want: true},
		{image: "localhost:5000/scclabs/sshgw", want: true},
		{image: "ghcr.io/scclabs/sshgw:", want: true},
		{image: "ghcr.io/scclabs/sshgw:latest@sha256:abcdef", want: true},
		{image: "", want: true},
	}
	for _, tc := range cases {
		if got := isUnpinnedGatewayImage(tc.image); got != tc.want {
			t.Errorf("isUnpinnedGatewayImage(%q) = %v, want %v", tc.image, got, tc.want)
		}
	}
}

func TestBuildMetricsServerOptions(t *testing.T) {
	secure := buildMetricsServerOptions(managerConfig{
		metricsAddr:   ":8443",
		secureMetrics: true,
	})
	if !secure.SecureServing {
		t.Fatalf("expected SecureServing=true")
	}
	if secure.FilterProvider == nil {
		t.Fatalf("expected native FilterProvider when secureMetrics=true")
	}
	if len(secure.TLSOpts) != 1 {
		t.Fatalf("expected 1 TLS option to disable HTTP/2 by default, got %d", len(secure.TLSOpts))
	}

	insecure := buildMetricsServerOptions(managerConfig{
		metricsAddr:   ":8080",
		secureMetrics: false,
		enableHTTP2:   true,
	})
	if insecure.SecureServing {
		t.Fatalf("expected SecureServing=false")
	}
	if insecure.FilterProvider != nil {
		t.Fatalf("expected nil FilterProvider when secureMetrics=false")
	}
	if len(insecure.TLSOpts) != 0 {
		t.Fatalf("expected 0 TLS options when enableHTTP2=true, got %d", len(insecure.TLSOpts))
	}
}
