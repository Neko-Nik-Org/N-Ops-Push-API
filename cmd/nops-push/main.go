// Command nops-push runs the push gateway.
//
//	nops-push              start the gateway (configured by environment variables)
//	nops-push healthcheck  exit 0 if the running gateway is healthy (for Docker)
package main

import (
	"context"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	grpchealth "google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/reflection"

	pushv1 "github.com/Neko-Nik-Org/N-Ops-Push-API/gen/nops/push/v1"
	"github.com/Neko-Nik-Org/N-Ops-Push-API/internal/apns"
	"github.com/Neko-Nik-Org/N-Ops-Push-API/internal/auth"
	"github.com/Neko-Nik-Org/N-Ops-Push-API/internal/config"
	"github.com/Neko-Nik-Org/N-Ops-Push-API/internal/fcm"
	"github.com/Neko-Nik-Org/N-Ops-Push-API/internal/gateway"
	"github.com/Neko-Nik-Org/N-Ops-Push-API/internal/grpcapi"
	"github.com/Neko-Nik-Org/N-Ops-Push-API/internal/health"
	"github.com/Neko-Nik-Org/N-Ops-Push-API/pkg/e2e"
)

// main is the gateway entry point. With the argument "healthcheck" it probes
// /health and exits (used by the Docker HEALTHCHECK); otherwise it runs the server.
func main() {
	if len(os.Args) > 1 && os.Args[1] == "healthcheck" {
		addr := os.Getenv("HEALTH_ADDR")
		if addr == "" {
			addr = "127.0.0.1:8081"
		}
		if err := health.Check(addr); err != nil {
			fmt.Fprintln(os.Stderr, "unhealthy:", err)
			os.Exit(1)
		}
		return
	}

	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	slog.SetDefault(log)
	if err := run(log); err != nil {
		log.Error("nops-push stopped", "err", err)
		os.Exit(1)
	}
}

// run wires the service together and blocks until shutdown:
//
//  1. load and validate configuration from the environment
//  2. load the Main API's trusted signer public keys
//  3. build the APNs and/or FCM senders that are configured
//  4. build the Gateway (the rules) and the gRPC guard (API key + rate limit)
//  5. start the gRPC server (TLS or mTLS if configured) and the /health endpoint
//  6. on SIGINT/SIGTERM stop accepting calls and drain in-flight ones
func run(log *slog.Logger) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	cfg, err := config.Load(os.Getenv)
	if err != nil {
		return fmt.Errorf("configuration: %w", err)
	}

	signers, err := loadSigners(cfg.SignerKeysPath)
	if err != nil {
		return fmt.Errorf("signer keys: %w", err)
	}

	// A nil interface (not a nil pointer) means "provider not configured".
	var apnsSender, fcmSender gateway.Sender
	if cfg.APNsEnabled() {
		keyPEM, err := os.ReadFile(cfg.APNsKeyPath)
		if err != nil {
			return fmt.Errorf("APNs key: %w", err)
		}
		c, err := apns.New(apns.Config{
			KeyPEM: keyPEM, KeyID: cfg.APNsKeyID, TeamID: cfg.APNsTeamID,
			Topic: cfg.APNsTopic, AlertTitle: cfg.APNsAlertTitle,
		})
		if err != nil {
			return err
		}
		apnsSender = c
	}
	if cfg.FCMEnabled() {
		sa, err := os.ReadFile(cfg.FCMServiceAccountPath)
		if err != nil {
			return fmt.Errorf("FCM service account: %w", err)
		}
		c, err := fcm.New(cfg.FCMProjectID, sa)
		if err != nil {
			return err
		}
		fcmSender = c
	}

	gw := gateway.New(signers, apnsSender, fcmSender, log)
	keys := auth.NewKeys(cfg.APIKeys)
	if keys.Empty() {
		log.Warn("API_KEYS is empty: every call is refused until you set it")
	}

	opts := []grpc.ServerOption{
		grpc.ChainUnaryInterceptor(grpcapi.UnaryGuard(keys, gateway.NewRateLimiter(cfg.RateLimitPerMin), log)),
		grpc.MaxRecvMsgSize(1 << 20), // 100 notifications of up to 2 KB fit easily
	}
	if cfg.TLSCert != "" {
		creds, err := serverTLS(cfg)
		if err != nil {
			return fmt.Errorf("TLS: %w", err)
		}
		opts = append(opts, grpc.Creds(creds))
	} else {
		log.Warn("TLS is off: use only on a private network or behind a TLS-terminating proxy")
	}

	srv := grpc.NewServer(opts...)
	pushv1.RegisterPushGatewayServer(srv, grpcapi.NewServer(gw))
	grpcHealth := grpchealth.NewServer()
	healthpb.RegisterHealthServer(srv, grpcHealth)
	if cfg.ReflectionEnabled {
		reflection.Register(srv)
	}

	httpHealth := &http.Server{
		Addr:              cfg.HealthAddr,
		Handler:           health.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
	}
	// Bind now so a busy health port stops startup instead of only logging.
	healthLis, err := net.Listen("tcp", cfg.HealthAddr)
	if err != nil {
		return fmt.Errorf("health endpoint: %w", err)
	}
	go func() {
		if err := httpHealth.Serve(healthLis); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Error("health endpoint stopped", "err", err)
		}
	}()

	lis, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		return err
	}
	go func() {
		<-ctx.Done()
		log.Info("shutting down")
		grpcHealth.Shutdown()
		_ = httpHealth.Close()
		srv.GracefulStop()
	}()

	log.Info("nops-push listening", "addr", lis.Addr().String(), "health", cfg.HealthAddr,
		"apns", cfg.APNsEnabled(), "fcm", cfg.FCMEnabled(), "tls", cfg.TLSCert != "", "mtls", cfg.MTLSEnabled())
	return srv.Serve(lis)
}

// serverTLS loads the server certificate and, if TLS_CLIENT_CA is set,
// requires every caller to present a certificate signed by that CA.
func serverTLS(cfg config.Config) (credentials.TransportCredentials, error) {
	cert, err := tls.LoadX509KeyPair(cfg.TLSCert, cfg.TLSKey)
	if err != nil {
		return nil, err
	}
	tc := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13}
	if cfg.MTLSEnabled() {
		caPEM, err := os.ReadFile(cfg.TLSClientCA)
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caPEM) {
			return nil, errors.New("no certificates found in TLS_CLIENT_CA")
		}
		tc.ClientCAs = pool
		tc.ClientAuth = tls.RequireAndVerifyClientCert
	}
	return credentials.NewTLS(tc), nil
}

// loadSigners reads one or more PEM public keys (several allow key rotation).
func loadSigners(path string) ([]*rsa.PublicKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var keys []*rsa.PublicKey
	for {
		var block *pem.Block
		block, data = pem.Decode(data)
		if block == nil {
			break
		}
		k, err := e2e.ParsePublicKeyPEM(pem.EncodeToMemory(block))
		if err != nil {
			return nil, err
		}
		keys = append(keys, k)
	}
	if len(keys) == 0 {
		return nil, errors.New("no PEM public key found")
	}
	return keys, nil
}
