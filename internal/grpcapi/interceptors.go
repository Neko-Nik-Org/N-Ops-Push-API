package grpcapi

import (
	"context"
	"log/slog"
	"strings"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/Neko-Nik-Org/N-Ops-Push-API/internal/auth"
	"github.com/Neko-Nik-Org/N-Ops-Push-API/internal/gateway"
)

// UnaryGuard runs before every handler. It checks the x-api-key header and the
// per-key rate limit, then logs one line per call: method, result code,
// duration and a fingerprint of the key used. It never logs request
// contents. gRPC health checks need no key and are not logged.
func UnaryGuard(keys *auth.Keys, limiter *gateway.RateLimiter, log *slog.Logger) grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		if strings.HasPrefix(info.FullMethod, "/grpc.health.v1.") {
			return handler(ctx, req)
		}
		start := time.Now()
		fp, err := authorize(ctx, keys, limiter)
		var resp any
		if err == nil {
			resp, err = handler(ctx, req)
		}
		log.Info("rpc", "method", info.FullMethod, "code", status.Code(err).String(),
			"ms", time.Since(start).Milliseconds(), "key", fp)
		return resp, err
	}
}

// authorize requires exactly one valid x-api-key and spends one rate-limit token.
// It returns the key's fingerprint (never the key) for logging.
func authorize(ctx context.Context, keys *auth.Keys, limiter *gateway.RateLimiter) (string, error) {
	md, _ := metadata.FromIncomingContext(ctx)
	vals := md.Get("x-api-key")
	if len(vals) != 1 {
		return "", status.Error(codes.Unauthenticated, "MISSING_API_KEY")
	}
	fp, ok := keys.Match(vals[0])
	if !ok {
		return "", status.Error(codes.Unauthenticated, "INVALID_API_KEY")
	}
	if !limiter.Allow(fp) {
		return fp, status.Error(codes.ResourceExhausted, "RATE_LIMITED")
	}
	return fp, nil
}
