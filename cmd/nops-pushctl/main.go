// Command nops-pushctl is a test client for nops-push. It plays the Main API
// (register, send, delete) and the app (decrypt), so you can try the whole
// flow from a terminal.
//
//	nops-pushctl keygen   -dir ./keys
//	nops-pushctl register -id dev-1 -provider fcm_fid -token <FID>
//	nops-pushctl send     -id dev-1 -token <FID> -text "Disk full on db-1"
//	nops-pushctl delete   -id dev-1
//	nops-pushctl decrypt  -device-key ./keys/device.key -b64 <nops-subject>
//
// The API key is read from NOPS_API_KEY.
package main

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"

	pushv1 "github.com/Neko-Nik-Org/N-Ops-Push-API/gen/nops/push/v1"
	"github.com/Neko-Nik-Org/N-Ops-Push-API/pkg/e2e"
)

const usage = `usage: nops-pushctl <command> [flags]

commands:
  keygen    create a signer key pair and a test device key pair
  register  register a device (as the Main API would)
  send      encrypt, sign and deliver one notification
  delete    remove a device
  decrypt   decrypt an nops-subject with a device key (what the app does)

run "nops-pushctl <command> -h" for the flags of a command`

// main dispatches to the sub-command named by the first argument.
func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, usage)
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "keygen":
		err = keygen(os.Args[2:])
	case "register":
		err = register(os.Args[2:])
	case "send":
		err = send(os.Args[2:])
	case "delete":
		err = del(os.Args[2:])
	case "decrypt":
		err = decrypt(os.Args[2:])
	default:
		fmt.Fprintln(os.Stderr, usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

// conn holds the flags every networked command shares.
type conn struct {
	addr, ca, cert, key, signerKey *string
}

// connFlags registers the connection flags shared by every networked command.
func connFlags(fs *flag.FlagSet) conn {
	return conn{
		addr:      fs.String("addr", "localhost:50051", "gateway address"),
		ca:        fs.String("ca", "", "CA certificate of the gateway (enables TLS)"),
		cert:      fs.String("cert", "", "client certificate for mTLS"),
		key:       fs.String("key", "", "client key for mTLS"),
		signerKey: fs.String("signer-key", "keys/signer.key", "signer private key (PEM)"),
	}
}

// dial opens a gRPC client: plaintext by default, TLS when -ca is given, and
// mTLS when -cert and -key are also given. The returned func closes the connection.
func (c conn) dial() (pushv1.PushGatewayClient, func(), error) {
	creds := insecure.NewCredentials()
	if *c.ca != "" {
		caPEM, err := os.ReadFile(*c.ca)
		if err != nil {
			return nil, nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caPEM) {
			return nil, nil, errors.New("no certificate in -ca")
		}
		tc := &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13}
		if *c.cert != "" {
			pair, err := tls.LoadX509KeyPair(*c.cert, *c.key)
			if err != nil {
				return nil, nil, err
			}
			tc.Certificates = []tls.Certificate{pair}
		}
		creds = credentials.NewTLS(tc)
	}
	cc, err := grpc.NewClient(*c.addr, grpc.WithTransportCredentials(creds))
	if err != nil {
		return nil, nil, err
	}
	return pushv1.NewPushGatewayClient(cc), func() { cc.Close() }, nil
}

// signer loads the signer private key that signs registrations and notifications.
func (c conn) signer() (*rsa.PrivateKey, error) {
	data, err := os.ReadFile(*c.signerKey)
	if err != nil {
		return nil, err
	}
	return e2e.ParsePrivateKeyPEM(data)
}

// callContext returns a 15 second context carrying the NOPS_API_KEY environment
// variable as the x-api-key header the gateway requires.
func callContext() (context.Context, context.CancelFunc) {
	key := os.Getenv("NOPS_API_KEY")
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	return metadata.AppendToOutgoingContext(ctx, "x-api-key", key), cancel
}

// keygen writes a signer key pair and a device key pair into -dir, for testing.
func keygen(args []string) error {
	fs := flag.NewFlagSet("keygen", flag.ExitOnError)
	dir := fs.String("dir", "keys", "output directory")
	fs.Parse(args)
	if err := os.MkdirAll(*dir, 0o700); err != nil {
		return err
	}
	for _, name := range []string{"signer", "device"} {
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			return err
		}
		priv, _ := e2e.MarshalPrivateKeyPEM(k)
		pub, _ := e2e.MarshalPublicKeyPEM(&k.PublicKey)
		if err := os.WriteFile(filepath.Join(*dir, name+".key"), priv, 0o600); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(*dir, name+".pub"), pub, 0o644); err != nil {
			return err
		}
	}
	fmt.Printf("wrote %s/signer.{key,pub} (Main API) and %s/device.{key,pub} (a test device)\n", *dir, *dir)
	return nil
}

var providers = map[string]pushv1.Provider{
	"apns": pushv1.Provider_APNS, "fcm_token": pushv1.Provider_FCM_TOKEN, "fcm_fid": pushv1.Provider_FCM_FID,
}

// register signs the device identifier with the signer key and registers the
// device, as the Main API would.
func register(args []string) error {
	fs := flag.NewFlagSet("register", flag.ExitOnError)
	c := connFlags(fs)
	id := fs.String("id", "", "device identifier")
	provider := fs.String("provider", "fcm_fid", "apns | fcm_token | fcm_fid")
	token := fs.String("token", "", "push token from the device")
	env := fs.String("env", "", "APNs only: development | production")
	fs.Parse(args)

	p, ok := providers[*provider]
	if !ok {
		return fmt.Errorf("unknown provider %q", *provider)
	}
	envs := map[string]pushv1.ApnsEnvironment{"": 0, "development": pushv1.ApnsEnvironment_DEVELOPMENT, "production": pushv1.ApnsEnvironment_PRODUCTION}
	e, ok := envs[*env]
	if !ok {
		return fmt.Errorf("unknown environment %q", *env)
	}
	signer, err := c.signer()
	if err != nil {
		return err
	}
	sig, err := e2e.Sign(signer, []byte(*id))
	if err != nil {
		return err
	}
	pubPEM, _ := e2e.MarshalPublicKeyPEM(&signer.PublicKey)

	client, closeFn, err := c.dial()
	if err != nil {
		return err
	}
	defer closeFn()
	ctx, cancel := callContext()
	defer cancel()
	_, err = client.RegisterDevice(ctx, &pushv1.RegisterDeviceRequest{
		DeviceIdentifier: *id, DeviceIdentifierSignature: sig, SignerPublicKey: string(pubPEM),
		Provider: p, PushToken: *token, ApnsEnvironment: e,
	})
	if err == nil {
		fmt.Println("registered", *id)
	}
	return err
}

// send encrypts a message for the device, signs it with the signer key and
// delivers it through the gateway, as the Main API would.
func send(args []string) error {
	fs := flag.NewFlagSet("send", flag.ExitOnError)
	c := connFlags(fs)
	id := fs.String("id", "", "device identifier")
	token := fs.String("token", "", "the device's push token (only its hash is sent)")
	devicePub := fs.String("device-pub", "keys/device.pub", "device public key (PEM)")
	text := fs.String("text", "Hello from nops-push", "plaintext to encrypt")
	typ := fs.String("type", "alert", "alert | background")
	priority := fs.String("priority", "high", "normal | high | critical")
	collapse := fs.String("collapse-id", "", "optional collapse id")
	ttl := fs.Int("ttl", 0, "seconds the provider keeps trying, 0 = default")
	fs.Parse(args)

	types := map[string]pushv1.NotificationType{"alert": pushv1.NotificationType_ALERT, "background": pushv1.NotificationType_BACKGROUND}
	prios := map[string]pushv1.Priority{"normal": pushv1.Priority_NORMAL, "high": pushv1.Priority_HIGH, "critical": pushv1.Priority_CRITICAL}
	if _, ok := types[*typ]; !ok {
		return fmt.Errorf("unknown type %q", *typ)
	}
	if _, ok := prios[*priority]; !ok {
		return fmt.Errorf("unknown priority %q", *priority)
	}

	signer, err := c.signer()
	if err != nil {
		return err
	}
	pubData, err := os.ReadFile(*devicePub)
	if err != nil {
		return err
	}
	dev, err := e2e.ParsePublicKeyPEM(pubData)
	if err != nil {
		return err
	}
	env, err := e2e.SealAndSign(signer, dev, *id, *token, e2e.Options{
		Type: *typ, Priority: *priority, CollapseID: *collapse, TTLSeconds: int32(*ttl),
	}, []byte(*text))
	if err != nil {
		return err
	}

	client, closeFn, err := c.dial()
	if err != nil {
		return err
	}
	defer closeFn()
	ctx, cancel := callContext()
	defer cancel()
	resp, err := client.Deliver(ctx, &pushv1.DeliverRequest{Notifications: []*pushv1.Notification{{
		DeviceIdentifier: env.DeviceIdentifier, PushTokenHash: env.PushTokenHash,
		Ciphertext: env.Ciphertext, Signature: env.Signature,
		Type: types[*typ], Priority: prios[*priority], CollapseId: env.CollapseID, TtlSeconds: env.TTLSeconds,
	}}})
	if err != nil {
		return err
	}
	fmt.Printf("sent=%d failed=%d unknown=%v\n", resp.GetSent(), resp.GetFailed(), resp.GetUnknown())
	fmt.Println("nops-subject:", base64.StdEncoding.EncodeToString(env.Ciphertext))
	return nil
}

// del signs the device identifier and asks the gateway to forget the device.
func del(args []string) error {
	fs := flag.NewFlagSet("delete", flag.ExitOnError)
	c := connFlags(fs)
	id := fs.String("id", "", "device identifier")
	fs.Parse(args)
	signer, err := c.signer()
	if err != nil {
		return err
	}
	sig, err := e2e.Sign(signer, []byte(*id))
	if err != nil {
		return err
	}
	client, closeFn, err := c.dial()
	if err != nil {
		return err
	}
	defer closeFn()
	ctx, cancel := callContext()
	defer cancel()
	if _, err := client.DeleteDevice(ctx, &pushv1.DeleteDeviceRequest{DeviceIdentifier: *id, DeviceIdentifierSignature: sig}); err != nil {
		return err
	}
	fmt.Println("deleted", *id)
	return nil
}

// decrypt opens an encrypted payload with a device key, as the mobile app does.
func decrypt(args []string) error {
	fs := flag.NewFlagSet("decrypt", flag.ExitOnError)
	keyPath := fs.String("device-key", "keys/device.key", "device private key (PEM)")
	b64 := fs.String("b64", "", "the nops-subject value from the push payload")
	fs.Parse(args)
	data, err := os.ReadFile(*keyPath)
	if err != nil {
		return err
	}
	priv, err := e2e.ParsePrivateKeyPEM(data)
	if err != nil {
		return err
	}
	ct, err := base64.StdEncoding.DecodeString(*b64)
	if err != nil {
		return err
	}
	pt, err := e2e.Open(priv, ct)
	if err != nil {
		return err
	}
	fmt.Println(string(pt))
	return nil
}
