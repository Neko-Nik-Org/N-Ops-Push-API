// Package grpcapi adapts the gateway to the gRPC API in proto/nops/push/v1.
// It only converts types and errors; every rule lives in package gateway.
package grpcapi

import (
	"context"
	"errors"
	"log/slog"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pushv1 "github.com/Neko-Nik-Org/N-Ops-Push-API/gen/nops/push/v1"
	"github.com/Neko-Nik-Org/N-Ops-Push-API/internal/gateway"
)

// Server implements pushv1.PushGatewayServer.
type Server struct {
	pushv1.UnimplementedPushGatewayServer
	gw *gateway.Gateway
}

// NewServer returns the gRPC service backed by gw.
func NewServer(gw *gateway.Gateway) *Server {
	return &Server{gw: gw}
}

// RegisterDevice converts the request and lets the gateway validate it and pin
// the signer key.
func (s *Server) RegisterDevice(ctx context.Context, req *pushv1.RegisterDeviceRequest) (*pushv1.RegisterDeviceResponse, error) {
	err := s.gw.Register(ctx, gateway.Registration{
		DeviceIdentifier:          req.GetDeviceIdentifier(),
		DeviceIdentifierSignature: req.GetDeviceIdentifierSignature(),
		SignerPublicKeyPEM:        req.GetSignerPublicKey(),
		Provider:                  providerName(req.GetProvider()),
		PushToken:                 req.GetPushToken(),
		APNsEnvironment:           environmentName(req.GetApnsEnvironment()),
	})
	if err != nil {
		return nil, toStatus(ctx, err)
	}
	return &pushv1.RegisterDeviceResponse{}, nil
}

// DeleteDevice removes a device after the gateway checks the pinned key's signature.
func (s *Server) DeleteDevice(ctx context.Context, req *pushv1.DeleteDeviceRequest) (*pushv1.DeleteDeviceResponse, error) {
	if err := s.gw.Delete(ctx, req.GetDeviceIdentifier(), req.GetDeviceIdentifierSignature()); err != nil {
		return nil, toStatus(ctx, err)
	}
	return &pushv1.DeleteDeviceResponse{}, nil
}

// Deliver converts a batch of up to 100 notifications and returns how many were
// sent, failed, and which device identifiers are unknown to the gateway.
func (s *Server) Deliver(ctx context.Context, req *pushv1.DeliverRequest) (*pushv1.DeliverResponse, error) {
	batch := make([]gateway.Notification, len(req.GetNotifications()))
	for i, n := range req.GetNotifications() {
		batch[i] = gateway.Notification{
			DeviceIdentifier: n.GetDeviceIdentifier(),
			PushTokenHash:    n.GetPushTokenHash(),
			Ciphertext:       n.GetCiphertext(),
			Signature:        n.GetSignature(),
			Type:             typeName(n.GetType()),
			Priority:         priorityName(n.GetPriority()),
			CollapseID:       n.GetCollapseId(),
			TTLSeconds:       n.GetTtlSeconds(),
		}
	}
	res, err := s.gw.Deliver(ctx, batch)
	if err != nil {
		return nil, toStatus(ctx, err)
	}
	return &pushv1.DeliverResponse{
		Sent:    int32(res.Sent),
		Failed:  int32(res.Failed),
		Unknown: res.Unknown,
	}, nil
}

// toStatus turns gateway errors into gRPC status codes. Internal details are
// logged, never returned to the caller.
func toStatus(ctx context.Context, err error) error {
	var invalid *gateway.InvalidError
	switch {
	case errors.As(err, &invalid):
		return status.Error(codes.InvalidArgument, invalid.Code)
	case errors.Is(err, gateway.ErrKeyMismatch):
		return status.Error(codes.PermissionDenied, "DEVICE_KEY_MISMATCH")
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return status.FromContextError(err).Err()
	default:
		slog.ErrorContext(ctx, "internal error", "err", err)
		return status.Error(codes.Internal, "INTERNAL")
	}
}

// Enum names become the strings the gateway (and the signature) use. An
// unspecified or unknown value maps to "", which the gateway rejects.

// providerName maps the proto enum to the gateway's provider string.
func providerName(p pushv1.Provider) string {
	switch p {
	case pushv1.Provider_APNS:
		return gateway.ProviderAPNs
	case pushv1.Provider_FCM_TOKEN:
		return gateway.ProviderFCMToken
	case pushv1.Provider_FCM_FID:
		return gateway.ProviderFCMFID
	}
	return ""
}

// environmentName maps the proto enum to "development" or "production".
func environmentName(e pushv1.ApnsEnvironment) string {
	switch e {
	case pushv1.ApnsEnvironment_DEVELOPMENT:
		return gateway.EnvDevelopment
	case pushv1.ApnsEnvironment_PRODUCTION:
		return gateway.EnvProduction
	}
	return ""
}

// typeName maps the proto enum to the notification type string.
func typeName(t pushv1.NotificationType) string {
	switch t {
	case pushv1.NotificationType_ALERT:
		return gateway.TypeAlert
	case pushv1.NotificationType_BACKGROUND:
		return gateway.TypeBackground
	}
	return ""
}

// priorityName maps the proto enum to the priority string.
func priorityName(p pushv1.Priority) string {
	switch p {
	case pushv1.Priority_NORMAL:
		return gateway.PriorityNormal
	case pushv1.Priority_HIGH:
		return gateway.PriorityHigh
	case pushv1.Priority_CRITICAL:
		return gateway.PriorityCritical
	}
	return ""
}
