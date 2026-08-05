// steadholme-migrate imports the retired Relay data plane into NewAPI.
//
// The command is intentionally dry-run by default. It never migrates legacy
// channel rows: CPA and the independent embedding channel are bootstrapped by
// NewAPI's declarative configuration instead.
package main

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
)

const (
	legacyDSNEnv = "LEGACY_RELAY_DATABASE_URL"
	targetDSNEnv = "NEWAPI_DATABASE_URL"
)

type commandConfig struct {
	apply     bool
	legacyDSN string
	targetDSN string
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := run(ctx, os.Args[1:], os.Getenv, os.Stdout); err != nil {
		_, _ = fmt.Fprintln(os.Stderr, "steadholme-migrate:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, getenv func(string) string, output io.Writer) error {
	config, err := parseCommandConfig(args, getenv)
	if err != nil {
		return err
	}

	legacyDB, err := openPostgres(ctx, config.legacyDSN, "legacy Relay database is unavailable")
	if err != nil {
		return err
	}
	defer legacyDB.Close()

	targetDB, err := openPostgres(ctx, config.targetDSN, "NewAPI database is unavailable")
	if err != nil {
		return err
	}
	defer targetDB.Close()

	if err := proveDistinctDatabases(ctx, legacyDB, targetDB); err != nil {
		return err
	}

	summary, err := executeMigration(ctx, legacyDB, targetDB, config.apply, time.Now().UTC())
	if err != nil {
		return err
	}

	mode := "dry-run"
	if config.apply {
		mode = "apply"
	}
	_, _ = fmt.Fprintf(output,
		"mode=%s owners=%d keys=%d active=%d revoked=%d expired=%d usage_rows=%d token_budget_review=%d channels=0\n",
		mode,
		summary.Owners,
		summary.Keys,
		summary.ActiveKeys,
		summary.RevokedKeys,
		summary.ExpiredKeys,
		summary.UsageRows,
		summary.TokenBudgetReview,
	)
	_, _ = fmt.Fprintln(output, "notice=legacy channels are intentionally not migrated; CPA and embedding channels use declarative bootstrap")
	if !config.apply {
		_, _ = fmt.Fprintln(output, "notice=dry-run completed without persistent writes; rerun with --apply to commit the migration")
	}
	return nil
}

func parseCommandConfig(args []string, getenv func(string) string) (commandConfig, error) {
	flags := flag.NewFlagSet("steadholme-migrate", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	apply := flags.Bool("apply", false, "commit the migration")
	if err := flags.Parse(args); err != nil {
		return commandConfig{}, errors.New("usage: steadholme-migrate [--apply]")
	}
	if flags.NArg() != 0 {
		return commandConfig{}, errors.New("usage: steadholme-migrate [--apply]")
	}

	legacyDSN := strings.TrimSpace(getenv(legacyDSNEnv))
	targetDSN := strings.TrimSpace(getenv(targetDSNEnv))
	if legacyDSN == "" {
		return commandConfig{}, fmt.Errorf("%s is required", legacyDSNEnv)
	}
	if targetDSN == "" {
		return commandConfig{}, fmt.Errorf("%s is required", targetDSNEnv)
	}
	if legacyDSN == targetDSN {
		return commandConfig{}, errors.New("legacy Relay and NewAPI must use different databases")
	}
	return commandConfig{apply: *apply, legacyDSN: legacyDSN, targetDSN: targetDSN}, nil
}

func openPostgres(ctx context.Context, dsn string, failureMessage string) (*sql.DB, error) {
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		return nil, errors.New(failureMessage)
	}
	db.SetMaxOpenConns(4)
	db.SetMaxIdleConns(2)
	if err := db.PingContext(ctx); err != nil {
		db.Close()
		return nil, safeDatabaseError(failureMessage, err)
	}
	return db, nil
}

// proveDistinctDatabases uses a random session advisory lock. PostgreSQL
// advisory locks are scoped to one database, so a second connection can take
// the same lock only when it points at a different database (or cluster). This
// catches aliases and differently credentialed DSNs without printing either
// connection string or requiring privileged server metadata access.
func proveDistinctDatabases(ctx context.Context, legacyDB, targetDB *sql.DB) error {
	var randomBytes [8]byte
	if _, err := rand.Read(randomBytes[:]); err != nil {
		return errors.New("cannot generate the database identity probe")
	}
	lockID := int64(binary.BigEndian.Uint64(randomBytes[:]) & uint64(^uint64(0)>>1))
	if lockID == 0 {
		lockID = 1
	}

	legacyConn, err := legacyDB.Conn(ctx)
	if err != nil {
		return safeDatabaseError("cannot reserve the legacy database identity probe", err)
	}
	defer legacyConn.Close()
	if _, err := legacyConn.ExecContext(ctx, "SELECT pg_advisory_lock($1)", lockID); err != nil {
		return safeDatabaseError("legacy database does not support the identity probe", err)
	}
	defer legacyConn.ExecContext(context.Background(), "SELECT pg_advisory_unlock($1)", lockID)

	targetConn, err := targetDB.Conn(ctx)
	if err != nil {
		return safeDatabaseError("cannot reserve the NewAPI database identity probe", err)
	}
	defer targetConn.Close()
	var acquired bool
	if err := targetConn.QueryRowContext(ctx, "SELECT pg_try_advisory_lock($1)", lockID).Scan(&acquired); err != nil {
		return safeDatabaseError("NewAPI database does not support the identity probe", err)
	}
	if !acquired {
		return errors.New("legacy Relay and NewAPI resolve to the same database; migration refused")
	}
	defer targetConn.ExecContext(context.Background(), "SELECT pg_advisory_unlock($1)", lockID)
	return nil
}

func safeDatabaseError(stage string, err error) error {
	type sqlStateError interface {
		SQLState() string
	}
	var stateErr sqlStateError
	if errors.As(err, &stateErr) {
		return fmt.Errorf("%s (SQLSTATE %s)", stage, stateErr.SQLState())
	}
	return errors.New(stage)
}
