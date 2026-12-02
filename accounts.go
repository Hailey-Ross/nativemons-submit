package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/go-sql-driver/mysql"
)

// account is what signing in to the review page needs from a FlexDex (pogo.hails.app) account.
type account struct {
	ID       uint64
	Username string
	Hash     string // bcrypt
	Disabled bool
}

type accounts interface {
	find(ctx context.Context, username string) (*account, error)
}

// mysqlAccounts reads FlexDex's users table through a user with a column grant (id, username, password,
// disabled, deleted_at), as Paint does. It never writes and never selects *.
type mysqlAccounts struct{ db *sql.DB }

func openAccounts() (*mysqlAccounts, error) {
	cfg := mysql.NewConfig()
	cfg.User = os.Getenv("NMSUBMIT_DB_USER")
	cfg.Passwd = os.Getenv("NMSUBMIT_DB_PASS")
	cfg.Net = "tcp"
	cfg.Addr = os.Getenv("NMSUBMIT_DB_HOST")
	cfg.DBName = os.Getenv("NMSUBMIT_DB_NAME")
	// As FlexDex and Paint: encrypted whenever the server offers TLS. NMSUBMIT_DB_TLS=true also verifies it.
	cfg.TLSConfig = env("NMSUBMIT_DB_TLS", "preferred")
	if cfg.User == "" || cfg.Addr == "" || cfg.DBName == "" {
		return nil, errors.New("NMSUBMIT_DB_HOST, NMSUBMIT_DB_USER and NMSUBMIT_DB_NAME must be set")
	}
	db, err := sql.Open("mysql", cfg.FormatDSN())
	if err != nil {
		return nil, fmt.Errorf("db open: %w", err)
	}
	db.SetMaxOpenConns(2)
	db.SetMaxIdleConns(1)
	db.SetConnMaxLifetime(5 * time.Minute)
	return &mysqlAccounts{db: db}, nil
}

func (m *mysqlAccounts) find(ctx context.Context, username string) (*account, error) {
	var a account
	err := m.db.QueryRowContext(ctx,
		`SELECT id, username, password, disabled FROM users WHERE username = ? AND deleted_at IS NULL`, username).
		Scan(&a.ID, &a.Username, &a.Hash, &a.Disabled)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &a, nil
}
