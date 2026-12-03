package sshgateway

// SSHHostKeyKey is the key of the host key in the <service>-hostkey Secret of
// an SSH Service. The gateway pins that key.
const SSHHostKeyKey = "ssh_host_ed25519_key"

// DefaultGatewayImage is the sshpiper image that serves an SSHGateway when the
// operator is not given another one.
const DefaultGatewayImage = "ghcr.io/tg123/sshpiperd:full-v1.6.1"
