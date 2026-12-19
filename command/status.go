package command

import (
	"context"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/google/subcommands"

	"github.com/corrupt952/sallyport/workspace"
)

type StatusCommand struct{}

func (*StatusCommand) Name() string     { return "status" }
func (*StatusCommand) Synopsis() string { return "Show workspace status for the current directory" }
func (*StatusCommand) Usage() string {
	return "status: Show workspace status for the current directory\n"
}

func (*StatusCommand) SetFlags(f *flag.FlagSet) {}

func (c *StatusCommand) Execute(_ context.Context, f *flag.FlagSet, _ ...interface{}) subcommands.ExitStatus {
	if f.NArg() != 0 {
		fmt.Fprint(os.Stderr, c.Usage())
		return subcommands.ExitUsageError
	}
	pwd, err := os.Getwd()
	if err != nil {
		return fail(err)
	}
	st, err := workspace.Inspect(pwd)
	if err != nil {
		return fail(err)
	}
	if st.Root == "" {
		fmt.Printf("no %s found from %s upwards\n", workspace.ConfigFileName, pwd)
		return subcommands.ExitSuccess
	}
	fmt.Printf("config: %s\n", st.ConfigPath)
	if st.TrustDetail != "" {
		fmt.Printf("trust:  %s (%s)\n", st.TrustState, st.TrustDetail)
	} else {
		fmt.Printf("trust:  %s\n", st.TrustState)
	}
	if st.HasConfig {
		fmt.Printf("expand: %t\n", st.Expand)
		fmt.Printf("env:    %s\n", strings.Join(st.EnvKeys, ", "))
	}
	return subcommands.ExitSuccess
}
