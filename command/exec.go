package command

import (
	"context"
	"flag"
	"fmt"
	"os"

	"github.com/google/subcommands"

	"github.com/corrupt952/sallyport/workspace"
)

type ExecCommand struct{}

func (*ExecCommand) Name() string     { return "exec" }
func (*ExecCommand) Synopsis() string { return "Run a command with the workspace environment applied" }
func (*ExecCommand) Usage() string {
	return "exec [--] <command> [args...]: Run a command with the workspace environment applied\n"
}

func (*ExecCommand) SetFlags(f *flag.FlagSet) {}

func (c *ExecCommand) Execute(_ context.Context, f *flag.FlagSet, _ ...interface{}) subcommands.ExitStatus {
	if f.NArg() == 0 {
		fmt.Fprint(os.Stderr, c.Usage())
		return subcommands.ExitUsageError
	}
	pwd, err := os.Getwd()
	if err != nil {
		return fail(err)
	}
	code, err := workspace.Exec(pwd, f.Args())
	if err != nil {
		return fail(err)
	}
	return subcommands.ExitStatus(code)
}
