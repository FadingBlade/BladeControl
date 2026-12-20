// Command blade-server runs the Blade Control portal.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/FadingBlade/BladeControl/internal/auth"
	"github.com/FadingBlade/BladeControl/internal/server"
	"github.com/FadingBlade/BladeControl/internal/store"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

func usage() {
	fmt.Fprintf(os.Stderr, `Blade Control portal %s

Usage:
  blade-server serve   [flags]   run the portal
  blade-server fingerprint [flags]   print the portal identity fingerprint
  blade-server reset-owner [flags]   delete all users so first-run setup can be repeated
  blade-server healthcheck [flags]   exit 0 if a local portal answers (for container health checks)
  blade-server version

Common flags:
  --data DIR        data directory (env BLADE_DATA_DIR, default ./data)

serve flags:
  --listen ADDR     listen address (env BLADE_LISTEN, default :8443)
  --host NAME       DNS name or IP clients use to reach the portal; repeatable,
                    or comma-separated (env BLADE_HOSTS). Required on first start.
  --retention DUR   metrics retention (default 24h)
`, version)
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

type hostList []string

func (h *hostList) String() string { return strings.Join(*h, ",") }
func (h *hostList) Set(v string) error {
	for _, p := range strings.Split(v, ",") {
		if p = strings.TrimSpace(p); p != "" {
			*h = append(*h, p)
		}
	}
	return nil
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	cmd, args := os.Args[1], os.Args[2:]
	switch cmd {
	case "serve":
		os.Exit(serve(args))
	case "fingerprint":
		os.Exit(fingerprint(args))
	case "reset-owner":
		os.Exit(resetOwner(args))
	case "healthcheck":
		os.Exit(healthcheck(args))
	case "version", "--version":
		fmt.Println("blade-server", version)
	case "help", "-h", "--help":
		usage()
	default:
		usage()
		os.Exit(2)
	}
}

func serve(args []string) int {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	data := fs.String("data", envOr("BLADE_DATA_DIR", "./data"), "data directory")
	listen := fs.String("listen", envOr("BLADE_LISTEN", ":8443"), "listen address")
	retention := fs.Duration("retention", 24*time.Hour, "metrics retention")
	var hosts hostList
	if v := os.Getenv("BLADE_HOSTS"); v != "" {
		_ = hosts.Set(v)
	}
	fs.Var(&hosts, "host", "DNS name or IP of the portal (repeatable)")
	_ = fs.Parse(args)

	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	if len(hosts) == 0 {
		hosts = hostList{"localhost", "127.0.0.1", "::1"}
		log.Warn("no --host given: the portal certificate is only valid for localhost. " +
			"Remote clients will refuse to connect; set --host to the name or IP they will use.")
	}
	srv, err := server.New(server.Config{
		DataDir: *data, Listen: *listen, Hosts: hosts, MetricsRetention: *retention, Version: version, Logger: log,
	})
	if err != nil {
		log.Error("startup failed", "error", err)
		return 1
	}
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		log.Error("cannot listen", "addr", *listen, "error", err)
		_ = srv.Close()
		return 1
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := srv.Serve(ctx, ln); err != nil {
		log.Error("server error", "error", err)
		return 1
	}
	log.Info("portal stopped")
	return 0
}

func fingerprint(args []string) int {
	fs := flag.NewFlagSet("fingerprint", flag.ExitOnError)
	data := fs.String("data", envOr("BLADE_DATA_DIR", "./data"), "data directory")
	_ = fs.Parse(args)
	fp, err := server.FingerprintFromDir(*data)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	fmt.Println(fp)
	return 0
}

func resetOwner(args []string) int {
	fs := flag.NewFlagSet("reset-owner", flag.ExitOnError)
	data := fs.String("data", envOr("BLADE_DATA_DIR", "./data"), "data directory")
	yes := fs.Bool("yes", false, "confirm: delete ALL users and sessions")
	_ = fs.Parse(args)
	if !*yes {
		fmt.Fprintln(os.Stderr, "This deletes every user account and session so the first-run setup can be repeated.")
		fmt.Fprintln(os.Stderr, "Stop the portal first. Devices, tokens and audit history are kept. Re-run with --yes.")
		return 2
	}
	st, err := store.OpenFile(filepath.Join(*data, "db"), store.Options{})
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	defer st.Close()
	if err := st.ResetUsers(); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	_ = st.AppendAudit(store.AuditEvent{Actor: "system", Action: "setup.reset_owner", Outcome: "success", Detail: "via CLI"})
	tok := auth.RandomToken("setup_")
	if err := server.WriteSetupToken(*data, tok); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	fmt.Println("All users removed. Start the portal and complete first-run setup with the token printed in its log.")
	return 0
}

// healthcheck probes the local portal. The certificate chain is verified
// against the portal's own CA (ignoring the host name, since the probe goes
// to loopback), so it also proves the portal presents its real identity.
func healthcheck(args []string) int {
	fs := flag.NewFlagSet("healthcheck", flag.ExitOnError)
	data := fs.String("data", envOr("BLADE_DATA_DIR", "./data"), "data directory")
	addr := fs.String("addr", envOr("BLADE_LISTEN", ":8443"), "portal listen address")
	_ = fs.Parse(args)
	caPEM, err := os.ReadFile(filepath.Join(*data, "pki", "ca.crt"))
	if err != nil {
		fmt.Fprintln(os.Stderr, "unhealthy:", err)
		return 1
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		fmt.Fprintln(os.Stderr, "unhealthy: invalid CA file")
		return 1
	}
	host, port, err := net.SplitHostPort(*addr)
	if err != nil {
		fmt.Fprintln(os.Stderr, "unhealthy:", err)
		return 1
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	hc := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{
		MinVersion: tls.VersionTLS13,
		// Chain verification is done manually so the host name is not checked.
		InsecureSkipVerify: true, //nolint:gosec
		VerifyConnection: func(cs tls.ConnectionState) error {
			inter := x509.NewCertPool()
			for _, c := range cs.PeerCertificates[1:] {
				inter.AddCert(c)
			}
			_, err := cs.PeerCertificates[0].Verify(x509.VerifyOptions{Roots: pool, Intermediates: inter})
			return err
		},
	}}}
	resp, err := hc.Get("https://" + net.JoinHostPort(host, port) + "/healthz")
	if err != nil {
		fmt.Fprintln(os.Stderr, "unhealthy:", err)
		return 1
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		fmt.Fprintln(os.Stderr, "unhealthy: HTTP", resp.StatusCode)
		return 1
	}
	fmt.Println("healthy")
	return 0
}
