package main

import (
	"slices"
	"testing"
)

const (
	testProxyBin        = "/sshgw-proxy"
	testListenAddrFlag  = "--listen-addr"
	testListenAddrValue = ":2222"
)

func TestProxyArgsFromOS(t *testing.T) {
	tests := []struct {
		name string
		in   []string
		want []string
	}{
		{
			name: "empty",
			in:   nil,
			want: nil,
		},
		{
			name: "binary only",
			in:   []string{testProxyBin},
			want: nil,
		},
		{
			name: "strips leading proxy subcommand",
			in:   []string{testProxyBin, "proxy", testListenAddrFlag, testListenAddrValue},
			want: []string{testListenAddrFlag, testListenAddrValue},
		},
		{
			name: "keeps direct flags unchanged",
			in:   []string{testProxyBin, testListenAddrFlag, testListenAddrValue},
			want: []string{testListenAddrFlag, testListenAddrValue},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := proxyArgsFromOS(tc.in)
			if !slices.Equal(got, tc.want) {
				t.Fatalf("proxyArgsFromOS(%v) = %v, want %v", tc.in, got, tc.want)
			}
		})
	}
}
