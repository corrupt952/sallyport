package command

import (
	"context"
	"flag"
	"fmt"
	"os"

	"github.com/google/subcommands"

	"github.com/corrupt952/sallyport/workspace"
)

type ListCommand struct{}

func (*ListCommand) Name() string     { return "list" }
func (*ListCommand) Synopsis() string { return "List trusted workspace configs" }
func (*ListCommand) Usage() string {
	return "list: List trusted workspace configs in the trust store\n"
}

func (*ListCommand) SetFlags(f *flag.FlagSet) {}

func (c *ListCommand) Execute(_ context.Context, f *flag.FlagSet, _ ...interface{}) subcommands.ExitStatus {
	if f.NArg() != 0 {
		fmt.Fprint(os.Stderr, c.Usage())
		return subcommands.ExitUsageError
	}
	grants, err := workspace.ListGrants()
	if err != nil {
		return fail(err)
	}
	if len(grants) == 0 {
		fmt.Println("no trusted configs")
		return subcommands.ExitSuccess
	}
	for _, g := range grants {
		fmt.Printf("%-10s %s\n", g.State, g.Path)
	}
	return subcommands.ExitSuccess
}
