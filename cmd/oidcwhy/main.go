// Command oidcwhy explains which GitHub Actions OIDC claim an AWS IAM trust
// policy rejects, and why. This pre-alpha build only predicts the `sub` claim.
package main

import (
	"os"

	"github.com/p3rformative/oidcwhy/internal/cli"
)

func main() {
	os.Exit(cli.Run(os.Args[1:], os.Stdout, os.Stderr))
}
