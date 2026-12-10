package main

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/freebeamer/accounts/accounts"
	"github.com/freebeamer/accounts/pkg/token"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

func main() {
	if err := run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

const usage = `freebeamer-accounts: FreeBeamer accounts, logins and rights

Usage:
  freebeamer-accounts serve [--addr HOST:PORT] [--database-url URL] [--signing-key PATH]
                            [--access-ttl D] [--refresh-ttl D] [--allow-registration] [--trust-proxy]
                            [--internal-addr HOST:PORT] [--internal-token TOKEN]
  freebeamer-accounts migrate [--database-url URL]
  freebeamer-accounts keygen --out PATH
  freebeamer-accounts account create --email EMAIL --name NAME [--database-url URL]   (password on stdin)
  freebeamer-accounts account disable --email EMAIL [--database-url URL]
  freebeamer-accounts membership grant --email EMAIL --garage UUID --role ROLE [--database-url URL]
  freebeamer-accounts membership revoke --email EMAIL --garage UUID [--database-url URL]

Roles: owner, manager, technician, viewer.
--database-url defaults to $FREEBEAMER_ACCOUNTS_DATABASE_URL.
--signing-key defaults to $FREEBEAMER_ACCOUNTS_SIGNING_KEY_FILE.
--internal-token defaults to $FREEBEAMER_INTERNAL_TOKEN.
`

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return errors.New(strings.TrimSpace(usage))
	}
	switch strings.Join(args[:min(2, len(args))], " ") {
	case "account create":
		return accountCreate(args[2:], stdin, stdout, stderr)
	case "account disable":
		return accountDisable(args[2:], stdout, stderr)
	case "membership grant":
		return membershipChange(args[2:], true, stdout, stderr)
	case "membership revoke":
		return membershipChange(args[2:], false, stdout, stderr)
	}
	switch args[0] {
	case "serve":
		return serve(args[1:], stdout, stderr)
	case "migrate":
		return migrate(args[1:], stdout, stderr)
	case "keygen":
		return keygen(args[1:], stdout, stderr)
	case "help", "-h", "--help":
		fmt.Fprint(stdout, usage)
		return nil
	}
	return errors.New(strings.TrimSpace(usage))
}

func databaseFlag(set *flag.FlagSet) *string {
	return set.String("database-url", os.Getenv("FREEBEAMER_ACCOUNTS_DATABASE_URL"), "PostgreSQL connection URL")
}

func openStore(ctx context.Context, url string) (*pgxpool.Pool, *accounts.Store, error) {
	if url == "" {
		return nil, nil, errors.New("--database-url or $FREEBEAMER_ACCOUNTS_DATABASE_URL is required")
	}
	pool, err := pgxpool.New(ctx, url)
	if err != nil {
		return nil, nil, err
	}
	if err := accounts.Migrate(ctx, pool); err != nil {
		pool.Close()
		return nil, nil, err
	}
	return pool, accounts.NewStore(pool), nil
}

func serve(args []string, stdout, stderr io.Writer) error {
	set := flag.NewFlagSet("serve", flag.ContinueOnError)
	set.SetOutput(stderr)
	addr := set.String("addr", ":8080", "address to listen on")
	dbURL := databaseFlag(set)
	keyPath := set.String("signing-key", os.Getenv("FREEBEAMER_ACCOUNTS_SIGNING_KEY_FILE"), "Ed25519 private key (PEM, PKCS#8)")
	accessTTL := set.Duration("access-ttl", 15*time.Minute, "access token lifetime")
	refreshTTL := set.Duration("refresh-ttl", 30*24*time.Hour, "refresh token lifetime")
	allowRegistration := set.Bool("allow-registration", false, "enable open self-registration at POST /v1/register")
	trustProxy := set.Bool("trust-proxy", false, "take the client IP from X-Real-IP (only behind the nginx proxy)")
	internalAddr := set.String("internal-addr", ":8081", "address for the service-to-service API (never publish it)")
	internalToken := set.String("internal-token", os.Getenv("FREEBEAMER_INTERNAL_TOKEN"), "shared secret for the service-to-service API (defaults to $FREEBEAMER_INTERNAL_TOKEN; empty disables it)")
	if err := set.Parse(args); err != nil {
		return err
	}
	if *keyPath == "" {
		return errors.New("serve: --signing-key or $FREEBEAMER_ACCOUNTS_SIGNING_KEY_FILE is required")
	}
	key, err := readKey(*keyPath)
	if err != nil {
		return err
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	pool, store, err := openStore(ctx, *dbURL)
	if err != nil {
		return err
	}
	defer pool.Close()
	server, err := accounts.NewServer(accounts.Config{
		Store: store, Signer: token.NewSigner(key),
		AccessTTL: *accessTTL, RefreshTTL: *refreshTTL,
		AllowRegistration: *allowRegistration, TrustProxy: *trustProxy,
		InternalToken: *internalToken,
	})
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "freebeamer-accounts: listening on %s (key %s)\n", *addr, token.KeyID(key.Public().(ed25519.PublicKey)))
	if *internalToken != "" {
		fmt.Fprintf(stdout, "freebeamer-accounts: internal API on %s\n", *internalAddr)
	}
	if err := server.Serve(ctx, *addr, *internalAddr); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func migrate(args []string, stdout, stderr io.Writer) error {
	set := flag.NewFlagSet("migrate", flag.ContinueOnError)
	set.SetOutput(stderr)
	dbURL := databaseFlag(set)
	if err := set.Parse(args); err != nil {
		return err
	}
	pool, _, err := openStore(context.Background(), *dbURL)
	if err != nil {
		return err
	}
	pool.Close()
	fmt.Fprintln(stdout, "freebeamer-accounts: schema up to date")
	return nil
}

func keygen(args []string, stdout, stderr io.Writer) error {
	set := flag.NewFlagSet("keygen", flag.ContinueOnError)
	set.SetOutput(stderr)
	out := set.String("out", "", "path to write the private key (must not exist)")
	if err := set.Parse(args); err != nil {
		return err
	}
	if *out == "" {
		return errors.New("keygen: --out is required")
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	der, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if err := pem.Encode(f, &pem.Block{Type: "PRIVATE KEY", Bytes: der}); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "wrote %s (key id %s)\n", *out, token.KeyID(public))
	return nil
}

func readKey(path string) (ed25519.PrivateKey, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(raw)
	if block == nil || block.Type != "PRIVATE KEY" {
		return nil, fmt.Errorf("%s: expected a PEM \"PRIVATE KEY\" block", path)
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	key, ok := parsed.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("%s: not an Ed25519 key", path)
	}
	return key, nil
}

func accountCreate(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	set := flag.NewFlagSet("account create", flag.ContinueOnError)
	set.SetOutput(stderr)
	email := set.String("email", "", "account email")
	name := set.String("name", "", "display name")
	dbURL := databaseFlag(set)
	if err := set.Parse(args); err != nil {
		return err
	}
	fmt.Fprintln(stderr, "password (read from stdin, one line):")
	line, err := bufio.NewReader(stdin).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	hash, err := accounts.HashPassword(strings.TrimRight(line, "\r\n"))
	if err != nil {
		return err
	}
	ctx := context.Background()
	pool, store, err := openStore(ctx, *dbURL)
	if err != nil {
		return err
	}
	defer pool.Close()
	account, err := store.CreateAccount(ctx, *email, *name, hash)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "created account %s (%s)\n", account.ID, account.Email)
	return nil
}

func accountDisable(args []string, stdout, stderr io.Writer) error {
	set := flag.NewFlagSet("account disable", flag.ContinueOnError)
	set.SetOutput(stderr)
	email := set.String("email", "", "account email")
	dbURL := databaseFlag(set)
	if err := set.Parse(args); err != nil {
		return err
	}
	ctx := context.Background()
	pool, store, err := openStore(ctx, *dbURL)
	if err != nil {
		return err
	}
	defer pool.Close()
	account, err := store.AccountByEmail(ctx, *email)
	if err != nil {
		return err
	}
	if err := store.DisableAccount(ctx, account.ID); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "disabled %s and revoked its sessions\n", account.Email)
	return nil
}

func membershipChange(args []string, grant bool, stdout, stderr io.Writer) error {
	set := flag.NewFlagSet("membership", flag.ContinueOnError)
	set.SetOutput(stderr)
	email := set.String("email", "", "account email")
	garage := set.String("garage", "", "garage UUID")
	role := set.String("role", "", "role (grant only)")
	dbURL := databaseFlag(set)
	if err := set.Parse(args); err != nil {
		return err
	}
	garageID, err := uuid.Parse(*garage)
	if err != nil {
		return fmt.Errorf("--garage: %w", err)
	}
	ctx := context.Background()
	pool, store, err := openStore(ctx, *dbURL)
	if err != nil {
		return err
	}
	defer pool.Close()
	account, err := store.AccountByEmail(ctx, *email)
	if err != nil {
		return err
	}
	if grant {
		if err := store.GrantMembership(ctx, account.ID, garageID, *role, nil); err != nil {
			return err
		}
		fmt.Fprintf(stdout, "%s is %s of garage %s\n", account.Email, *role, garageID)
		return nil
	}
	if err := store.RevokeMembership(ctx, account.ID, garageID); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "removed %s from garage %s\n", account.Email, garageID)
	return nil
}
