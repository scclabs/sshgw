package main

import (
	"slices"
	"testing"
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
			in:   []string{"/sshgw-proxy"},
			want: nil,
		},
		{
			name: "strips leading proxy subcommand",
			in:   []string{"/sshgw-proxy", "proxy", "--listen-addr", ":2222"},
			want: []string{"--listen-addr", ":2222"},
		},
		{
			name: "keeps direct flags unchanged",
			in:   []string{"/sshgw-proxy", "--listen-addr", ":2222"},
			want: []string{"--listen-addr", ":2222"},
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
