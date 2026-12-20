// Command blade-client is the Blade Control agent for Linux and Windows.
package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/FadingBlade/BladeControl/internal/client"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

func usage() {
	fmt.Fprintf(os.Stderr, `Blade Control client %s

Usage:
  blade-client enroll --portal https://HOST:PORT --token TOKEN [--fingerprint sha256:...] [--name NAME]
  blade-client run
  blade-client status
  blade-client forget --yes
  blade-client version

Common flags:
  --dir DIR   state directory (env BLADE_CLIENT_DIR, default %s)

enroll verifies the portal identity first. Pass --fingerprint (shown in the
portal's Add Device dialog) to pin it, or you will be asked to confirm the
fingerprint shown. The enrollment token is only sent after the identity is
verified. 'forget' deletes local credentials only; also revoke the device in
the portal.
`, version, client.DefaultStateDir())
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	cmd, args := os.Args[1], os.Args[2:]
	switch cmd {
	case "enroll":
		os.Exit(enroll(args))
	case "run":
		os.Exit(run(args))
	case "status":
		os.Exit(status(args))
	case "forget":
		os.Exit(forget(args))
	case "version", "--version":
		fmt.Println("blade-client", version)
	case "help", "-h", "--help":
		usage()
	default:
		usage()
		os.Exit(2)
	}
}

func enroll(args []string) int {
	fs := flag.NewFlagSet("enroll", flag.ExitOnError)
	dir := fs.String("dir", client.DefaultStateDir(), "state directory")
	portal := fs.String("portal", "", "portal URL, e.g. https://portal.example.com:8443")
	token := fs.String("token", os.Getenv("BLADE_ENROLL_TOKEN"), "one-time enrollment token (env BLADE_ENROLL_TOKEN)")
	fp := fs.String("fingerprint", os.Getenv("BLADE_PORTAL_FINGERPRINT"), "expected portal fingerprint")
	name := fs.String("name", "", "display name (default: hostname)")
	_ = fs.Parse(args)
	if *portal == "" || *token == "" {
		fmt.Fprintln(os.Stderr, "error: --portal and --token are required")
		return 2
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	cfg, err := client.Enroll(ctx, client.EnrollOptions{
		PortalURL: *portal, Token: *token, Fingerprint: *fp, Name: *name, StateDir: *dir, ClientVersion: version,
		Confirm: func(host, fingerprint string) (bool, error) {
			fmt.Printf("\nYou are enrolling with portal %s\nIts identity fingerprint is:\n\n  %s\n\n", host, fingerprint)
			fmt.Println("Compare this with the fingerprint shown in the portal (Add Device) or printed by")
			fmt.Println("'blade-server fingerprint'. If it differs, answer no.")
			fmt.Print("Trust this portal and continue? [yes/no]: ")
			line, err := bufio.NewReader(os.Stdin).ReadString('\n')
			if err != nil {
				return false, errors.New("no interactive input available; pass --fingerprint")
			}
			return strings.EqualFold(strings.TrimSpace(line), "yes"), nil
		},
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "enrollment failed:", err)
		return 1
	}
	fmt.Printf("Enrolled as device %s with portal %s\nStart the client with: blade-client run\n", cfg.DeviceID, cfg.PortalURL)
	return 0
}

func run(args []string) int {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	dir := fs.String("dir", client.DefaultStateDir(), "state directory")
	_ = fs.Parse(args)
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	err := client.Run(ctx, client.RunOptions{StateDir: *dir, ClientVersion: version, Logger: log})
	if err != nil {
		log.Error("client stopped", "error", err)
		if errors.Is(err, client.ErrRevoked) {
			return 3
		}
		return 1
	}
	return 0
}

func status(args []string) int {
	fs := flag.NewFlagSet("status", flag.ExitOnError)
	dir := fs.String("dir", client.DefaultStateDir(), "state directory")
	_ = fs.Parse(args)
	s, err := client.Status(*dir)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	fmt.Println(s)
	return 0
}

func forget(args []string) int {
	fs := flag.NewFlagSet("forget", flag.ExitOnError)
	dir := fs.String("dir", client.DefaultStateDir(), "state directory")
	yes := fs.Bool("yes", false, "confirm deletion of local credentials")
	_ = fs.Parse(args)
	if !*yes {
		fmt.Fprintln(os.Stderr, "This deletes this device's local credentials. Re-run with --yes.")
		return 2
	}
	if err := client.Forget(*dir); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	fmt.Println("Local credentials removed. Remember to revoke the device in the portal.")
	return 0
}
