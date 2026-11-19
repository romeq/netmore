package main

import (
	"fmt"
	"os"
)

var version = "dev"

const defaultConfig = "/etc/netmore/netmore.yaml"

const usage = `NetMore - scan reconstruction, SSH monitoring and fail2ban blocking

Usage:
  netmore run          [-c config]                 monitor live traffic and SSH logs
  netmore analyze      -r capture.pcap [flags]      reconstruct scans from a capture
  netmore analyze      --auth-log /var/log/auth.log summarise SSH activity from a log
  netmore stats        [-c config] [-since 24h]     summarise stored events
  netmore show         [-c config] <id|ip>          print the stored nmap reconstruction
  netmore test-notify  [-c config]                  send a test notification
  netmore check-config [-c config]                  validate the configuration
  netmore doctor       [-c config] [-json]          check for software and settings that stop NetMore
  netmore version

Run "netmore <command> -h" for command flags.
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	var err error
	args := os.Args[2:]
	switch os.Args[1] {
	case "run":
		err = cmdRun(args)
	case "analyze", "analyse":
		err = cmdAnalyze(args)
	case "stats":
		err = cmdStats(args)
	case "show":
		err = cmdShow(args)
	case "test-notify":
		err = cmdTestNotify(args)
	case "check-config":
		err = cmdCheckConfig(args)
	case "doctor":
		err = cmdDoctor(args)
	case "version", "-v", "--version":
		fmt.Println("netmore", version)
	case "help", "-h", "--help":
		fmt.Print(usage)
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n%s", os.Args[1], usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "netmore:", err)
		os.Exit(1)
	}
}
