package client

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"time"

	"github.com/FadingBlade/BladeControl/internal/metrics"
	"github.com/FadingBlade/BladeControl/internal/protocol"
)

// ErrRevoked means the portal has revoked this device. The client stops
// reconnecting; the administrator must issue a new enrollment token.
var ErrRevoked = errors.New("this device has been revoked by the portal")

// ErrCertExpired means the device certificate has expired.
var ErrCertExpired = errors.New("the device certificate has expired; re-enroll this device")

// RunOptions configures Run.
type RunOptions struct {
	StateDir      string
	ClientVersion string
	Logger        *slog.Logger
	MinBackoff    time.Duration // default 1s
	MaxBackoff    time.Duration // default 60s
	// OnConnected, if set, is called after each successful hello_ack.
	OnConnected func()
}

// Run keeps the device connected to its portal until ctx is cancelled or the
// device is revoked. It reconnects with jittered exponential backoff.
func Run(ctx context.Context, o RunOptions) error {
	if o.StateDir == "" {
		o.StateDir = DefaultStateDir()
	}
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	if o.MinBackoff <= 0 {
		o.MinBackoff = time.Second
	}
	if o.MaxBackoff <= 0 {
		o.MaxBackoff = time.Minute
	}
	id, err := LoadIdentity(o.StateDir)
	if err != nil {
		return err
	}
	portal, err := ParsePortalURL(id.Config.PortalURL)
	if err != nil {
		return err
	}
	log := o.Logger.With("device", id.Config.DeviceID, "portal", portal.Host)
	col := metrics.New()

	tr := &http.Transport{
		TLSClientConfig: &tls.Config{
			MinVersion:   tls.VersionTLS13,
			RootCAs:      id.Pool, // only the pinned portal CA is trusted
			ServerName:   portal.Hostname(),
			Certificates: []tls.Certificate{id.Pair},
		},
		ForceAttemptHTTP2:   true,
		TLSHandshakeTimeout: 10 * time.Second,
	}
	defer tr.CloseIdleConnections()
	hc := &http.Client{Transport: tr}

	backoff := o.MinBackoff
	for {
		if ctx.Err() != nil {
			return nil
		}
		if time.Now().After(id.Pair.Leaf.NotAfter) {
			return ErrCertExpired
		}
		start := time.Now()
		err := session(ctx, hc, portal.String(), id, col, o, log)
		switch {
		case ctx.Err() != nil:
			return nil
		case errors.Is(err, ErrRevoked):
			return err
		}
		if time.Since(start) > 30*time.Second {
			backoff = o.MinBackoff // it was a healthy session; start over
		}
		wait := backoff/2 + time.Duration(rand.Int64N(int64(backoff/2)+1))
		log.Warn("disconnected from portal; will retry", "error", err, "retry_in", wait.Round(time.Millisecond))
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(wait):
		}
		if backoff *= 2; backoff > o.MaxBackoff {
			backoff = o.MaxBackoff
		}
	}
}

// session runs one connection until it ends.
func session(ctx context.Context, hc *http.Client, portal string, id *Identity, col *metrics.Collector, o RunOptions, log *slog.Logger) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	pr, pw := io.Pipe()
	defer pw.Close()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, portal+"/agent/v1/connect", pr)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-ndjson")

	// Send hello before the request returns so the server sees it immediately.
	hello, err := protocol.Encode(protocol.TypeHello, "", protocol.Hello{
		ClientVersion: o.ClientVersion, ProtocolVersions: []int{protocol.Version},
		Inventory: col.Inventory(), Capabilities: col.Capabilities(),
	})
	if err != nil {
		return err
	}
	go func() { _, _ = pw.Write(hello) }()

	resp, err := hc.Do(req)
	if err != nil {
		return fmt.Errorf("connect: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		if resp.StatusCode == http.StatusForbidden && containsCode(raw, "device_revoked") {
			return ErrRevoked
		}
		return fmt.Errorf("portal rejected the connection: HTTP %d %s", resp.StatusCode, trimBody(raw))
	}

	rd := protocol.NewReader(resp.Body)
	env, err := rd.Read()
	if err != nil {
		return fmt.Errorf("waiting for hello_ack: %w", err)
	}
	if env.Type == protocol.TypeBye {
		return byeError(env)
	}
	var ack protocol.HelloAck
	if env.Type != protocol.TypeHelloAck || protocol.Decode(env, &ack) != nil {
		return errors.New("unexpected first message from portal")
	}
	if ack.ProtocolVersion != protocol.Version {
		return fmt.Errorf("portal selected unsupported protocol version %d", ack.ProtocolVersion)
	}
	if ack.DeviceID != id.Config.DeviceID {
		return errors.New("portal acknowledged a different device ID")
	}
	interval := time.Duration(ack.HeartbeatIntervalSeconds) * time.Second
	if interval < time.Second || interval > 5*time.Minute {
		interval = protocol.DefaultHeartbeatSeconds * time.Second
	}
	log.Info("connected to portal", "heartbeat", interval)
	if o.OnConnected != nil {
		o.OnConnected()
	}

	// Reader goroutine: only bye/error matter in this milestone.
	readErr := make(chan error, 1)
	go func() {
		for {
			env, err := rd.Read()
			if err != nil {
				readErr <- err
				return
			}
			switch env.Type {
			case protocol.TypeBye:
				readErr <- byeError(env)
				return
			case protocol.TypeError:
				var em protocol.ErrorMsg
				_ = protocol.Decode(env, &em)
				log.Warn("portal reported an error", "code", em.Code, "message", em.Message)
			}
		}
	}()

	var seq uint64
	send := func() error {
		seq++
		b, err := protocol.Encode(protocol.TypeHeartbeat, "", protocol.Heartbeat{
			Seq: seq, CollectedAt: time.Now().UTC(), Metrics: col.Sample(),
		})
		if err != nil {
			return err
		}
		_, err = pw.Write(b)
		return err
	}
	if err := send(); err != nil {
		return err
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case err := <-readErr:
			return err
		case <-t.C:
			if err := send(); err != nil {
				return fmt.Errorf("send heartbeat: %w", err)
			}
		}
	}
}

func byeError(env *protocol.Envelope) error {
	var b protocol.Bye
	_ = protocol.Decode(env, &b)
	if b.Reason == protocol.ReasonRevoked {
		return ErrRevoked
	}
	return fmt.Errorf("portal closed the connection: %s %s", b.Reason, b.Message)
}

func containsCode(raw []byte, code string) bool {
	return len(raw) > 0 && indexOf(string(raw), `"`+code+`"`) >= 0
}

func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}

func trimBody(b []byte) string {
	s := string(b)
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}
