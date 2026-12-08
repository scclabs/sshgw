package main

import (
	"os"

	"github.com/scclabs/sshgw/internal/proxy"
)

func runProxy(args []string) {
	if code := proxy.RunCLI(args); code != 0 {
		os.Exit(code)
	}
}
