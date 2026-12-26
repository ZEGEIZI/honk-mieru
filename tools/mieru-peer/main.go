// Minimal loopback interop server harness running the official upstream
// enfein/mieru v3 protocol.Mux + socks5.Server (the exact mita server stack)
// from a protojson ServerConfig file.
package main

import (
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"

	apicommon "github.com/enfein/mieru/v3/apis/common"
	"github.com/enfein/mieru/v3/apis/trafficpattern"
	"github.com/enfein/mieru/v3/pkg/appctl/appctlcommon"
	"github.com/enfein/mieru/v3/pkg/appctl/appctlpb"
	"github.com/enfein/mieru/v3/pkg/common"
	"github.com/enfein/mieru/v3/pkg/log"
	"github.com/enfein/mieru/v3/pkg/protocol"
	"github.com/enfein/mieru/v3/pkg/socks5"
	"google.golang.org/protobuf/encoding/protojson"
)

func main() {
	configPath := flag.String("config", "", "path to protojson ServerConfig file")
	verbose := flag.Bool("verbose", false, "enable mieru debug logging to stderr")
	flag.Parse()

	if *configPath == "" {
		fmt.Fprintln(os.Stderr, "mieru-peer: --config is required")
		os.Exit(2)
	}

	if *verbose {
		log.SetLevel("DEBUG")
		log.SetOutput(os.Stderr)
	} else {
		log.SetFormatter(&log.NilFormatter{})
	}

	raw, err := os.ReadFile(*configPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "mieru-peer: read config: %v\n", err)
		os.Exit(1)
	}

	cfg := &appctlpb.ServerConfig{}
	if err := protojson.Unmarshal(raw, cfg); err != nil {
		fmt.Fprintf(os.Stderr, "mieru-peer: unmarshal ServerConfig: %v\n", err)
		os.Exit(1)
	}

	// Ensure raw passwords are hashed into HashedPassword like mita does at load time.
	cfg.Users = appctlcommon.HashUserPasswords(cfg.GetUsers(), false)

	tp, err := trafficpattern.NewConfig(cfg.TrafficPattern)
	if err != nil {
		fmt.Fprintf(os.Stderr, "mieru-peer: invalid trafficPattern: %v\n", err)
		os.Exit(1)
	}
	tcpIdleTimeout, err := appctlcommon.ParseServerTCPIdleTimeout(
		cfg.GetAdvancedSettings().GetTcpIdleTimeout(),
	)
	if err != nil {
		fmt.Fprintf(os.Stderr, "mieru-peer: invalid tcpIdleTimeout: %v\n", err)
		os.Exit(1)
	}

	users := appctlcommon.UserListToMap(cfg.GetUsers())
	mux := protocol.NewMux(false).
		SetTrafficPattern(tp).
		SetServerUsers(users).
		SetServerTCPIdleTimeout(tcpIdleTimeout)

	mtu := common.DefaultMTU
	if cfg.GetMtu() != 0 {
		mtu = int(cfg.GetMtu())
	}
	endpoints, err := appctlcommon.AddrPortToUnderlayProperties(
		cfg.GetListenIPAddress(),
		cfg.GetPortBindings(),
		mtu,
	)
	if err != nil {
		fmt.Fprintf(os.Stderr, "mieru-peer: endpoints: %v\n", err)
		os.Exit(1)
	}
	mux.SetEndpoints(endpoints)

	dnsHosts, err := appctlcommon.TransformDNSHosts(cfg.GetDns())
	if err != nil {
		fmt.Fprintf(os.Stderr, "mieru-peer: dns hosts: %v\n", err)
		os.Exit(1)
	}

	socks5Srv, err := socks5.New(&socks5.Config{
		AuthOpts:            socks5.Auth{ClientSideAuthentication: true},
		DualStackPreference: common.DualStackPreference(cfg.GetDns().GetDualStack()),
		Egress:              cfg.GetEgress(),
		HandshakeTimeout:    10 * time.Second,
		Resolver:            apicommon.HostMapResolver{Resolver: &net.Resolver{}, Hosts: dnsHosts},
		Users:               users,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "mieru-peer: create socks5 server: %v\n", err)
		os.Exit(1)
	}

	if err := mux.Start(); err != nil {
		fmt.Fprintf(os.Stderr, "mieru-peer: start mux: %v\n", err)
		os.Exit(1)
	}

	serveErr := make(chan error, 1)
	go func() {
		serveErr <- socks5Srv.Serve(mux)
	}()

	// Signal readiness to the Rust test harness once listeners are bound.
	fmt.Fprintln(os.Stdout, "READY")
	_ = os.Stdout.Sync()

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	select {
	case <-sigCh:
	case err := <-serveErr:
		if err != nil {
			fmt.Fprintf(os.Stderr, "mieru-peer: serve exited: %v\n", err)
		}
	}

	_ = socks5Srv.Close()
	_ = mux.Close()
}
