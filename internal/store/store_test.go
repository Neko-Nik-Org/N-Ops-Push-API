package store

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"

	"github.com/Neko-Nik-Org/N-Ops-Push-API/internal/gateway"
)

// Needs a real Postgres instance: set POSTGRES_TEST_DSN to run these, e.g.
//
//	POSTGRES_TEST_DSN="postgres://nops:nops@localhost:5432/nops_push_test?sslmode=disable" go test ./internal/store/...
func open(t *testing.T) *Postgres {
	t.Helper()
	dsn := os.Getenv("POSTGRES_TEST_DSN")
	if dsn == "" {
		t.Skip("POSTGRES_TEST_DSN not set; skipping (needs a real Postgres instance)")
	}
	s, err := Open(context.Background(), "pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(context.Background(), "TRUNCATE devices"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func dev(id, key, token string) gateway.Device {
	now := time.Unix(1_700_000_000, 0).UTC()
	return gateway.Device{
		Identifier: id, SignerKeyPEM: key, Provider: gateway.ProviderFCMToken,
		PushToken: token, PushTokenHash: "h-" + token, CreatedAt: now, UpdatedAt: now,
	}
}

func TestUpsertGetDeleteCount(t *testing.T) {
	s := open(t)
	ctx := context.Background()

	if err := s.Upsert(ctx, dev("a", "key-1", "tok-1")); err != nil {
		t.Fatal(err)
	}
	got, err := s.Get(ctx, "a")
	if err != nil || got.PushToken != "tok-1" || got.SignerKeyPEM != "key-1" {
		t.Fatalf("Get = %+v, %v", got, err)
	}

	// Same key: token refresh is accepted.
	refresh := dev("a", "key-1", "tok-2")
	refresh.UpdatedAt = refresh.UpdatedAt.Add(time.Hour)
	if err := s.Upsert(ctx, refresh); err != nil {
		t.Fatal(err)
	}
	got, _ = s.Get(ctx, "a")
	if got.PushToken != "tok-2" || !got.UpdatedAt.After(got.CreatedAt) {
		t.Fatalf("after refresh = %+v", got)
	}

	// Other key: rejected and nothing changes.
	if err := s.Upsert(ctx, dev("a", "key-2", "tok-evil")); !errors.Is(err, gateway.ErrKeyMismatch) {
		t.Fatalf("takeover err = %v", err)
	}
	got, _ = s.Get(ctx, "a")
	if got.PushToken != "tok-2" || got.SignerKeyPEM != "key-1" {
		t.Fatalf("row changed by rejected upsert: %+v", got)
	}

	if err := s.Upsert(ctx, dev("b", "key-1", "tok-b")); err != nil {
		t.Fatal(err)
	}
	if n, _ := s.Count(ctx); n != 2 {
		t.Fatalf("Count = %d", n)
	}
	if err := s.Delete(ctx, "a"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Get(ctx, "a"); !errors.Is(err, gateway.ErrNotFound) {
		t.Fatalf("Get after delete = %v", err)
	}
}
