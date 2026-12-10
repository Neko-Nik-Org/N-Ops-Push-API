package grpcapi

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"io"
	"log/slog"
	"net"
	"strings"
	"sync/atomic"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"

	pushv1 "github.com/Neko-Nik-Org/N-Ops-Push-API/gen/nops/push/v1"
	"github.com/Neko-Nik-Org/N-Ops-Push-API/internal/auth"
	"github.com/Neko-Nik-Org/N-Ops-Push-API/internal/gateway"
	"github.com/Neko-Nik-Org/N-Ops-Push-API/pkg/e2e"
)

const apiKey = "test-api-key-0123456789abcdef0123456789"

type countingSender struct{ n atomic.Int32 }

func (s *countingSender) Send(context.Context, gateway.Device, gateway.Push) (gateway.Outcome, error) {
	s.n.Add(1)
	return gateway.Delivered, nil
}

// setup starts the real server with its interceptor on an in-memory
// connection and returns a client for it.
func setup(t *testing.T, ratePerMinute int) (pushv1.PushGatewayClient, *countingSender) {
	t.Helper()
	fcm := &countingSender{}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	gw := gateway.New(gateway.NewMemoryStore(), nil, fcm, log)

	lis := bufconn.Listen(1 << 20)
	srv := grpc.NewServer(grpc.ChainUnaryInterceptor(
		UnaryGuard(auth.NewKeys([]string{apiKey}), gateway.NewRateLimiter(ratePerMinute), log),
	))
	pushv1.RegisterPushGatewayServer(srv, NewServer(gw))
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)

	conn, err := grpc.NewClient("passthrough:///bufnet",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return lis.DialContext(ctx) }),
		grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return pushv1.NewPushGatewayClient(conn), fcm
}

func withKey(key string) context.Context {
	return metadata.AppendToOutgoingContext(context.Background(), "x-api-key", key)
}

func keys(t *testing.T) (signer, device *rsa.PrivateKey, signerPEM string) {
	t.Helper()
	var err error
	if signer, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
		t.Fatal(err)
	}
	if device, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
		t.Fatal(err)
	}
	pemBytes, err := e2e.MarshalPublicKeyPEM(&signer.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return signer, device, string(pemBytes)
}

func TestRequiresAPIKey(t *testing.T) {
	client, _ := setup(t, 100)
	req := &pushv1.DeleteDeviceRequest{DeviceIdentifier: "x"}
	if _, err := client.DeleteDevice(context.Background(), req); status.Code(err) != codes.Unauthenticated {
		t.Errorf("no key: %v", err)
	}
	if _, err := client.DeleteDevice(withKey("wrong-key"), req); status.Code(err) != codes.Unauthenticated {
		t.Errorf("wrong key: %v", err)
	}
	if _, err := client.DeleteDevice(withKey(apiKey), req); err != nil {
		t.Errorf("right key: %v", err)
	}
}

func TestRateLimit(t *testing.T) {
	client, _ := setup(t, 2)
	req := &pushv1.DeleteDeviceRequest{DeviceIdentifier: "x"}
	client.DeleteDevice(withKey(apiKey), req)
	client.DeleteDevice(withKey(apiKey), req)
	if _, err := client.DeleteDevice(withKey(apiKey), req); status.Code(err) != codes.ResourceExhausted {
		t.Fatalf("third call: %v", err)
	}
}

func TestRegisterAndDeliver(t *testing.T) {
	client, fcm := setup(t, 100)
	signer, device, signerPEM := keys(t)
	id, token := "dev-1", "fcm-token-"+strings.Repeat("x", 40)

	sig, _ := e2e.Sign(signer, []byte(id))
	_, err := client.RegisterDevice(withKey(apiKey), &pushv1.RegisterDeviceRequest{
		DeviceIdentifier: id, DeviceIdentifierSignature: sig, SignerPublicKey: signerPEM,
		Provider: pushv1.Provider_FCM_TOKEN, PushToken: token,
	})
	if err != nil {
		t.Fatalf("RegisterDevice: %v", err)
	}

	toProto := func(env e2e.Envelope) *pushv1.Notification {
		return &pushv1.Notification{
			DeviceIdentifier: env.DeviceIdentifier, PushTokenHash: env.PushTokenHash,
			Ciphertext: env.Ciphertext, Signature: env.Signature,
			Type: pushv1.NotificationType_ALERT, Priority: pushv1.Priority_CRITICAL,
		}
	}
	good, _ := e2e.SealAndSign(signer, &device.PublicKey, id, token, e2e.Options{Priority: "critical"}, []byte("panic"))
	ghost, _ := e2e.SealAndSign(signer, &device.PublicKey, "ghost", token, e2e.Options{Priority: "critical"}, []byte("x"))

	resp, err := client.Deliver(withKey(apiKey), &pushv1.DeliverRequest{
		Notifications: []*pushv1.Notification{toProto(good), toProto(ghost)},
	})
	if err != nil {
		t.Fatalf("Deliver: %v", err)
	}
	if resp.GetSent() != 1 || resp.GetFailed() != 0 || len(resp.GetUnknown()) != 1 || resp.GetUnknown()[0] != "ghost" {
		t.Fatalf("response = %v", resp)
	}
	if fcm.n.Load() != 1 {
		t.Fatalf("provider called %d times", fcm.n.Load())
	}
}

func TestErrorsMapToCodes(t *testing.T) {
	client, _ := setup(t, 100)
	signer, _, signerPEM := keys(t)
	other, _, otherPEM := keys(t)
	token := "fcm-token-" + strings.Repeat("y", 40)

	register := func(key *rsa.PrivateKey, pubPEM string, sig []byte) error {
		if sig == nil {
			sig, _ = e2e.Sign(key, []byte("dev-1"))
		}
		_, err := client.RegisterDevice(withKey(apiKey), &pushv1.RegisterDeviceRequest{
			DeviceIdentifier: "dev-1", DeviceIdentifierSignature: sig, SignerPublicKey: pubPEM,
			Provider: pushv1.Provider_FCM_TOKEN, PushToken: token,
		})
		return err
	}

	err := register(signer, signerPEM, []byte("bad"))
	if s, _ := status.FromError(err); s.Code() != codes.InvalidArgument || s.Message() != "INVALID_SIGNATURE" {
		t.Errorf("bad signature: %v", err)
	}
	if err := register(signer, signerPEM, nil); err != nil {
		t.Fatal(err)
	}
	if err := register(other, otherPEM, nil); status.Code(err) != codes.PermissionDenied {
		t.Errorf("takeover: %v", err)
	}
	if _, err := client.Deliver(withKey(apiKey), &pushv1.DeliverRequest{}); status.Code(err) != codes.InvalidArgument {
		t.Errorf("empty batch: %v", err)
	}
}
