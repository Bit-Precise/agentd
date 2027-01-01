// Command agentedge is the stateless horizontally scalable HTTP service edge
// (design 4.4).
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"agentd/internal/cliutil"
	"agentd/internal/edge"
)

const usage = `agentedge — agentd stateless HTTP service edge

  agentedge run [-c config.yaml]   serve workspace wildcard HTTPS and reverse-proxy via relays
  agentedge version
`

func main() {
	args := os.Args[1:]
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		fmt.Print(usage)
		return
	}
	fs := flag.NewFlagSet(args[0], flag.ExitOnError)
	cfgPath := fs.String("c", cliutil.Env("AGENTEDGE_CONFIG", "/etc/agentedge/config.yaml"), "configuration file")
	switch args[0] {
	case "run":
		_, err := cliutil.ParseInterleaved(fs, args[1:])
		cliutil.Fatal(err)
		cliutil.Fatal(run(*cfgPath))
	case "version":
		fmt.Println("agentedge", edge.Version)
	default:
		cliutil.Fatal(fmt.Errorf("unknown command %q", args[0]))
	}
}

func run(path string) error {
	cfg, err := edge.LoadConfig(path)
	if err != nil {
		return err
	}
	lg, err := cfg.Log.NewLogger()
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	srv, err := edge.NewServer(cfg, edge.Options{Logger: lg})
	if err != nil {
		return err
	}
	return srv.Run(ctx)
}
