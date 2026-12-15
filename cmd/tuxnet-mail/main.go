package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"tuxnet-mail/internal/auth"
	"tuxnet-mail/internal/config"
	"tuxnet-mail/internal/db"
	"tuxnet-mail/internal/version"
	"tuxnet-mail/internal/web"
)

func main() {
	cfg, err := config.Load()
	if err != nil {
		slog.Error("configuration_invalid", "error", err)
		os.Exit(1)
	}

	logger := newLogger(cfg.LogFormat, cfg.LogLevel)
	slog.SetDefault(logger)

	if cfg.SessionSecretEphemeral {
		logger.Warn("ephemeral_session_secret",
			"detail", "SESSION_SECRET is not set; generated an ephemeral key so sessions will reset on restart and cannot be shared across replicas",
		)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	repo, err := db.NewRepository(ctx, cfg.ConnString(), db.TableNames{
		Schema:      cfg.DBSchema,
		Account:     cfg.DBTableAccount,
		Aliases:     cfg.DBTableAliases,
		Domain:      cfg.DBTableDomain,
		TLSPolicies: cfg.DBTableTLSPolicies,
	})
	if err != nil {
		if errors.Is(err, db.ErrDatabaseNotFound) {
			logger.Error("database_not_found",
				"error", err,
				"hint", "the configured PostgreSQL database does not exist and will not be created automatically; create the database first",
			)
		} else {
			logger.Error("database_connect_failed", "error", err)
		}
		os.Exit(1)
	}
	defer repo.Close()
	repo.SetDefaultMaxAliases(cfg.MaxUserAliases)

	var initialAdmin *db.InitialAdmin
	if cfg.InitialAdminEmail != "" {
		hasher := auth.NewHasher(cfg.PasswordScheme, cfg.PasswordRounds)
		pwHash, hashErr := hasher.Hash(cfg.InitialAdminPassword)
		if hashErr != nil {
			logger.Error("initial_admin_password_hash_failed", "error", hashErr)
			os.Exit(1)
		}
		initialAdmin = &db.InitialAdmin{
			Username:     cfg.InitialAdminUsername,
			Domain:       cfg.InitialAdminDomain,
			PasswordHash: pwHash,
		}
	}

	initCtx, initCancel := context.WithTimeout(ctx, 15*time.Second)
	initRes, err := repo.EnsureSchema(initCtx, cfg.CreateTLSPoliciesTable, initialAdmin)
	initCancel()
	if err != nil {
		if errors.Is(err, db.ErrInitialAdminRequired) {
			logger.Error("database_schema_init_failed",
				"error", err,
				"hint", "set INITIAL_ADMIN_EMAIL (valid email address) and INITIAL_ADMIN_PASSWORD when bootstrapping empty tables",
			)
		} else {
			logger.Error("database_schema_init_failed", "error", err)
		}
		os.Exit(1)
	}
	if len(initRes.CreatedTables) > 0 {
		logger.Info("database_schema_initialized",
			"schema", cfg.DBSchema,
			"created_tables", initRes.CreatedTables,
			"create_tlspolicies_table", cfg.CreateTLSPoliciesTable,
			"created_admin", initRes.CreatedAdminEmail,
		)
	}

	checkCtx, checkCancel := context.WithTimeout(ctx, 3*time.Second)
	tlsPoliciesAvailable, tlsCheckErr := repo.HasTLSPoliciesTable(checkCtx)
	checkCancel()
	if tlsCheckErr != nil {
		logger.Warn("tls_policies_table_check_failed",
			"schema", cfg.DBSchema,
			"table", cfg.DBTableTLSPolicies,
			"error", tlsCheckErr,
		)
	}

	srv, err := web.NewServer(cfg, repo, logger)
	if err != nil {
		logger.Error("server_init_failed", "error", err)
		os.Exit(1)
	}

	httpServer := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}

	errCh := make(chan error, 1)
	go func() {
		logger.Info("server_starting",
			"version", version.Display(),
			"listen_addr", cfg.ListenAddr,
			"db_schema", cfg.DBSchema,
			"password_scheme", cfg.PasswordScheme,
			"cookie_secure", cfg.CookieSecure,
			"max_user_aliases", cfg.MaxUserAliases,
			"tls_policies_available", tlsPoliciesAvailable,
		)
		if serveErr := httpServer.ListenAndServe(); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			errCh <- serveErr
		}
		close(errCh)
	}()

	select {
	case <-ctx.Done():
		logger.Info("server_shutting_down")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if err := httpServer.Shutdown(shutdownCtx); err != nil {
			logger.Error("server_shutdown_error", "error", err)
			os.Exit(1)
		}
		logger.Info("server_stopped")
	case serveErr := <-errCh:
		if serveErr != nil {
			logger.Error("server_failed", "error", serveErr)
			os.Exit(1)
		}
	}
}

func newLogger(format, level string) *slog.Logger {
	var lvl slog.Level
	switch level {
	case "debug":
		lvl = slog.LevelDebug
	case "warn":
		lvl = slog.LevelWarn
	case "error":
		lvl = slog.LevelError
	default:
		lvl = slog.LevelInfo
	}
	opts := &slog.HandlerOptions{Level: lvl}
	if format == "json" {
		return slog.New(slog.NewJSONHandler(os.Stdout, opts))
	}
	return slog.New(slog.NewTextHandler(os.Stdout, opts))
}
