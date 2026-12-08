package main

import (
	"os"

	"github.com/scclabs/sshgw/internal/proxy"
)

func proxyArgsFromOS(osArgs []string) []string {
	if len(osArgs) <= 1 {
		return nil
	}
	args := osArgs[1:]
	if args[0] == "proxy" {
		args = args[1:]
	}
	return args
}

func main() {
	if code := proxy.RunCLI(proxyArgsFromOS(os.Args)); code != 0 {
		os.Exit(code)
	}
}
