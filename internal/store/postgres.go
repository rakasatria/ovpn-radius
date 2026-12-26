package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	_ "github.com/jackc/pgx/v5/stdlib"

	"gss.co.id/ovpn-radius/internal/config"
	secretbox "gss.co.id/ovpn-radius/internal/crypto"
)

type PostgresStore struct {
	db  *sql.DB
	box *secretbox.Box
}

func NewPostgresStore(ctx context.Context, cfg config.DatabaseConfig, box *secretbox.Box, runMigrations bool) (*PostgresStore, error) {
	if box == nil {
		return nil, errors.New("secretbox (MASTER_KEY) is required for PostgreSQL store")
	}
	dsn := cfg.ConnectionString()
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		return nil, fmt.Errorf("open postgres: %w", err)
	}
	if cfg.MaxOpenConns > 0 {
		db.SetMaxOpenConns(cfg.MaxOpenConns)
	}
	if cfg.MaxIdleConns > 0 {
		db.SetMaxIdleConns(cfg.MaxIdleConns)
	}
	if cfg.ConnMaxLifetime > 0 {
		db.SetConnMaxLifetime(time.Duration(cfg.ConnMaxLifetime) * time.Second)
	}

	pingCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := db.PingContext(pingCtx); err != nil {
		db.Close()
		return nil, fmt.Errorf("ping postgres: %w", err)
	}

	s := &PostgresStore{db: db, box: box}
	if runMigrations {
		if err := s.Migrate(ctx); err != nil {
			db.Close()
			return nil, fmt.Errorf("migrate postgres: %w", err)
		}
	}
	return s, nil
}

func (s *PostgresStore) Close() error {
	if s.db == nil {
		return nil
	}
	return s.db.Close()
}

func (s *PostgresStore) encryptField(plain, aad string) (string, error) {
	if s.box == nil || plain == "" {
		return plain, nil
	}
	return s.box.EncryptWithAAD(plain, aad)
}

func (s *PostgresStore) decryptField(stored, aad string) (string, error) {
	if s.box == nil || stored == "" {
		return stored, nil
	}
	return s.box.DecryptWithAAD(stored, aad)
}

func isUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		return pgErr.Code == "23505"
	}
	return false
}

func (s *PostgresStore) Migrate(ctx context.Context) error {
	schema := `
CREATE TABLE IF NOT EXISTS admin_users (
	id BIGSERIAL PRIMARY KEY,
	username TEXT NOT NULL UNIQUE,
	password_hash TEXT NOT NULL,
	role TEXT NOT NULL DEFAULT 'admin',
	status TEXT NOT NULL DEFAULT 'active',
	session_version BIGINT NOT NULL DEFAULT 1,
	last_login_at TIMESTAMPTZ NULL,
	disabled_at TIMESTAMPTZ NULL,
	password_changed_at TIMESTAMPTZ NULL,
	created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
	updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
ALTER TABLE admin_users ADD COLUMN IF NOT EXISTS status TEXT NOT NULL DEFAULT 'active';
ALTER TABLE admin_users ADD COLUMN IF NOT EXISTS session_version BIGINT NOT NULL DEFAULT 1;
ALTER TABLE admin_users ADD COLUMN IF NOT EXISTS last_login_at TIMESTAMPTZ NULL;
ALTER TABLE admin_users ADD COLUMN IF NOT EXISTS disabled_at TIMESTAMPTZ NULL;
ALTER TABLE admin_users ADD COLUMN IF NOT EXISTS password_changed_at TIMESTAMPTZ NULL;
DROP INDEX IF EXISTS idx_admin_users_username_lower;
CREATE INDEX IF NOT EXISTS idx_admin_users_username_lower_lookup ON admin_users (LOWER(username));

CREATE TABLE IF NOT EXISTS admin_audit_logs (
	id BIGSERIAL PRIMARY KEY,
	actor_username TEXT NOT NULL DEFAULT '',
	action TEXT NOT NULL,
	target_username TEXT NOT NULL DEFAULT '',
	result TEXT NOT NULL,
	reason TEXT NOT NULL DEFAULT '',
	client_ip TEXT NOT NULL DEFAULT '',
	created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_admin_audit_logs_created_at ON admin_audit_logs(created_at DESC);

CREATE TABLE IF NOT EXISTS users (
	id BIGSERIAL PRIMARY KEY,
	username TEXT NOT NULL UNIQUE,
	password_hash TEXT NOT NULL DEFAULT '',
	auth_source TEXT NOT NULL DEFAULT 'local',
	full_name TEXT NOT NULL DEFAULT '',
	email TEXT NOT NULL DEFAULT '',
	enabled BOOLEAN NOT NULL DEFAULT TRUE,
	status TEXT NOT NULL DEFAULT 'active',
	archived_at TIMESTAMPTZ NULL,
	framed_ip TEXT NOT NULL DEFAULT '',
	session_timeout INT NOT NULL DEFAULT 0,
	idle_timeout INT NOT NULL DEFAULT 0,
	acct_interim_interval INT NOT NULL DEFAULT 0,
	max_sessions INT NOT NULL DEFAULT 0,
	class_name TEXT NOT NULL DEFAULT '',
	expires_at TIMESTAMPTZ NULL,
	notes TEXT NOT NULL DEFAULT '',
	created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
	updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
ALTER TABLE users ADD COLUMN IF NOT EXISTS status TEXT NOT NULL DEFAULT 'active';
ALTER TABLE users ADD COLUMN IF NOT EXISTS archived_at TIMESTAMPTZ NULL;
CREATE INDEX IF NOT EXISTS idx_users_status ON users(status);
CREATE UNIQUE INDEX IF NOT EXISTS idx_users_username_lower ON users (LOWER(username));

CREATE TABLE IF NOT EXISTS user_attributes (
	id BIGSERIAL PRIMARY KEY,
	user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	attribute_name TEXT NOT NULL,
	attribute_value TEXT NOT NULL,
	op TEXT NOT NULL DEFAULT '='
);
CREATE INDEX IF NOT EXISTS idx_user_attributes_user_id ON user_attributes(user_id);

CREATE TABLE IF NOT EXISTS nas_clients (
	id BIGSERIAL PRIMARY KEY,
	name TEXT NOT NULL UNIQUE,
	ip_address TEXT NOT NULL,
	secret TEXT NOT NULL,
	coa_port INT NOT NULL DEFAULT 3799,
	description TEXT NOT NULL DEFAULT '',
	enabled BOOLEAN NOT NULL DEFAULT TRUE,
	created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
	updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS sessions (
	id BIGSERIAL PRIMARY KEY,
	acct_session_id TEXT NOT NULL UNIQUE,
	client_id TEXT NOT NULL DEFAULT '',
	openvpn_cid TEXT NOT NULL DEFAULT '',
	username TEXT NOT NULL,
	auth_source TEXT NOT NULL DEFAULT 'local',
	nas_ip TEXT NOT NULL DEFAULT '',
	nas_identifier TEXT NOT NULL DEFAULT '',
	framed_ip TEXT NOT NULL DEFAULT '',
	calling_station_id TEXT NOT NULL DEFAULT '',
	class_hex TEXT NOT NULL DEFAULT '',
	status TEXT NOT NULL DEFAULT 'active',
	start_time TIMESTAMPTZ NOT NULL DEFAULT NOW(),
	last_update_time TIMESTAMPTZ NOT NULL DEFAULT NOW(),
	stop_time TIMESTAMPTZ NULL,
	session_time BIGINT NOT NULL DEFAULT 0,
	session_timeout INT NOT NULL DEFAULT 0,
	input_octets BIGINT NOT NULL DEFAULT 0,
	output_octets BIGINT NOT NULL DEFAULT 0,
	terminate_cause TEXT NOT NULL DEFAULT '',
	acct_start_pending BOOLEAN NOT NULL DEFAULT FALSE,
	pending_terminate_cause TEXT NOT NULL DEFAULT ''
);
ALTER TABLE sessions ADD COLUMN IF NOT EXISTS session_timeout INT NOT NULL DEFAULT 0;
ALTER TABLE sessions ADD COLUMN IF NOT EXISTS acct_start_pending BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE sessions ADD COLUMN IF NOT EXISTS pending_terminate_cause TEXT NOT NULL DEFAULT '';
CREATE INDEX IF NOT EXISTS idx_sessions_status ON sessions(status);
CREATE INDEX IF NOT EXISTS idx_sessions_username ON sessions(username);
CREATE INDEX IF NOT EXISTS idx_sessions_client_id ON sessions(client_id);
CREATE INDEX IF NOT EXISTS idx_sessions_framed_ip ON sessions(framed_ip);

CREATE TABLE IF NOT EXISTS auth_challenges (
	state_id TEXT PRIMARY KEY,
	username TEXT NOT NULL,
	client_id TEXT NOT NULL DEFAULT '',
	radius_state BYTEA NOT NULL,
	prompt TEXT NOT NULL DEFAULT '',
	echo BOOLEAN NOT NULL DEFAULT FALSE,
	expires_at TIMESTAMPTZ NOT NULL,
	created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_auth_challenges_expires ON auth_challenges(expires_at);

CREATE TABLE IF NOT EXISTS auth_logs (
	id BIGSERIAL PRIMARY KEY,
	username TEXT NOT NULL,
	auth_source TEXT NOT NULL DEFAULT '',
	nas_ip TEXT NOT NULL DEFAULT '',
	calling_station_id TEXT NOT NULL DEFAULT '',
	reply TEXT NOT NULL,
	reason TEXT NOT NULL DEFAULT '',
	created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_auth_logs_created_at ON auth_logs(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_auth_logs_username ON auth_logs(username);

CREATE TABLE IF NOT EXISTS pki_ca (
	id BIGSERIAL PRIMARY KEY,
	name TEXT NOT NULL,
	algorithm TEXT NOT NULL,
	subject TEXT NOT NULL,
	serial TEXT NOT NULL,
	cert_pem TEXT NOT NULL,
	key_pem TEXT NOT NULL,
	tls_crypt_key TEXT NOT NULL DEFAULT '',
	valid_from TIMESTAMPTZ NOT NULL,
	valid_to TIMESTAMPTZ NOT NULL,
	created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS certificates (
	id BIGSERIAL PRIMARY KEY,
	user_id BIGINT NULL REFERENCES users(id) ON DELETE SET NULL,
	username TEXT NOT NULL DEFAULT '',
	cert_type TEXT NOT NULL,
	common_name TEXT NOT NULL,
	algorithm TEXT NOT NULL,
	serial TEXT NOT NULL UNIQUE,
	fingerprint TEXT NOT NULL,
	cert_pem TEXT NOT NULL,
	key_pem TEXT NOT NULL,
	status TEXT NOT NULL DEFAULT 'active',
	revoked_at TIMESTAMPTZ NULL,
	revoke_reason TEXT NOT NULL DEFAULT '',
	valid_from TIMESTAMPTZ NOT NULL,
	valid_to TIMESTAMPTZ NOT NULL,
	created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_certificates_username ON certificates(username);
CREATE INDEX IF NOT EXISTS idx_certificates_status ON certificates(status);

CREATE TABLE IF NOT EXISTS app_settings (
	key TEXT PRIMARY KEY,
	value TEXT NOT NULL,
	updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
`
	_, err := s.db.ExecContext(ctx, schema)
	return err
}

// --- Admin Users ---

const adminSelectCols = `id, username, password_hash, role, status, session_version, last_login_at, disabled_at, password_changed_at, created_at, updated_at`

func scanAdminRow(scanner interface{ Scan(dest ...any) error }) (*AdminUser, error) {
	var a AdminUser
	var lastLogin, disabledAt, pwChanged sql.NullTime
	err := scanner.Scan(
		&a.ID, &a.Username, &a.PasswordHash, &a.Role, &a.Status, &a.SessionVersion,
		&lastLogin, &disabledAt, &pwChanged, &a.CreatedAt, &a.UpdatedAt,
	)
	if err != nil {
		return nil, err
	}
	if a.Role == "" {
		a.Role = "admin"
	}
	if a.Status == "" {
		a.Status = AdminStatusActive
	}
	if a.SessionVersion <= 0 {
		a.SessionVersion = 1
	}
	if lastLogin.Valid {
		t := lastLogin.Time
		a.LastLoginAt = &t
	}
	if disabledAt.Valid {
		t := disabledAt.Time
		a.DisabledAt = &t
	}
	if pwChanged.Valid {
		t := pwChanged.Time
		a.PasswordChangedAt = &t
	}
	return &a, nil
}

func (s *PostgresStore) HasAdminUser(ctx context.Context) (bool, error) {
	var cnt int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM admin_users`).Scan(&cnt); err != nil {
		return false, err
	}
	return cnt > 0, nil
}

func (s *PostgresStore) GetAdminByID(ctx context.Context, id int64) (*AdminUser, error) {
	a, err := scanAdminRow(s.db.QueryRowContext(ctx,
		`SELECT `+adminSelectCols+` FROM admin_users WHERE id = $1`, id,
	))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return a, err
}

func (s *PostgresStore) GetAdminByUsername(ctx context.Context, username string) (*AdminUser, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+adminSelectCols+` FROM admin_users WHERE LOWER(username) = LOWER($1) ORDER BY id ASC`,
		strings.TrimSpace(username),
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var matches []AdminUser
	for rows.Next() {
		a, err := scanAdminRow(rows)
		if err != nil {
			return nil, err
		}
		matches = append(matches, *a)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return pickUnambiguousAdmin(matches, username)
}

func (s *PostgresStore) ListAdmins(ctx context.Context, search string) ([]AdminUser, error) {
	q := `SELECT ` + adminSelectCols + ` FROM admin_users`
	var args []any
	if sTrim := strings.TrimSpace(search); sTrim != "" {
		q += ` WHERE username ILIKE $1 OR role ILIKE $1 OR status ILIKE $1`
		args = append(args, "%"+sTrim+"%")
	}
	q += ` ORDER BY CASE WHEN status = 'active' THEN 0 ELSE 1 END, LOWER(username) ASC`
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var list []AdminUser
	for rows.Next() {
		a, err := scanAdminRow(rows)
		if err != nil {
			return nil, err
		}
		list = append(list, *a)
	}
	return list, rows.Err()
}

func (s *PostgresStore) CreateAdmin(ctx context.Context, username, passwordHash, role string) (*AdminUser, error) {
	username = strings.TrimSpace(username)
	role = strings.TrimSpace(strings.ToLower(role))
	if role == "" {
		role = "admin"
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtext('admin_users_lower:' || LOWER($1)))`, username); err != nil {
		return nil, err
	}
	var existing int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM admin_users WHERE LOWER(username) = LOWER($1)`, username).Scan(&existing); err != nil {
		return nil, err
	}
	if existing > 0 {
		return nil, ErrDuplicate
	}
	a, err := scanAdminRow(tx.QueryRowContext(ctx, `
		INSERT INTO admin_users (username, password_hash, role, status, session_version, password_changed_at)
		VALUES ($1, $2, $3, 'active', 1, NOW())
		RETURNING `+adminSelectCols,
		username, passwordHash, role,
	))
	if err != nil {
		if isUniqueViolation(err) {
			return nil, ErrDuplicate
		}
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return a, nil
}

// BootstrapFirstAdmin atomically creates the initial administrator and persists runtime settings
// inside a single ACID PostgreSQL transaction so a partial failure can never leave a completed
// install without an administrator or overwrite existing administrators.
func (s *PostgresStore) BootstrapFirstAdmin(ctx context.Context, username, passwordHash, role, settingKey, settingValue string) (*AdminUser, error) {
	username = strings.TrimSpace(username)
	role = strings.TrimSpace(strings.ToLower(role))
	if role == "" {
		role = "admin"
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtext('ovpn_radius_first_run_bootstrap'))`); err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtext('admin_users_lower:' || LOWER($1)))`, username); err != nil {
		return nil, err
	}
	var cnt int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM admin_users`).Scan(&cnt); err != nil {
		return nil, err
	}
	if cnt > 0 {
		return nil, ErrDuplicate
	}
	a, err := scanAdminRow(tx.QueryRowContext(ctx, `
		INSERT INTO admin_users (username, password_hash, role, status, session_version, password_changed_at)
		VALUES ($1, $2, $3, 'active', 1, NOW())
		RETURNING `+adminSelectCols,
		username, passwordHash, role,
	))
	if err != nil {
		if isUniqueViolation(err) {
			return nil, ErrDuplicate
		}
		return nil, err
	}
	if strings.TrimSpace(settingKey) != "" {
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO app_settings (key, value, updated_at)
			VALUES ($1, $2, NOW())
			ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = NOW()`,
			settingKey, settingValue,
		); err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return a, nil
}

func (s *PostgresStore) DisableAdmin(ctx context.Context, id int64, actorUsername string) (*AdminUser, error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	// Serialize all active-admin checks across concurrent transactions
	rows, err := tx.QueryContext(ctx, `SELECT id, username, status FROM admin_users ORDER BY id ASC FOR UPDATE`)
	if err != nil {
		return nil, err
	}
	var targetFound bool
	var targetUsername, targetStatus string
	activeCount := 0
	var allRows []AdminUser
	for rows.Next() {
		var rid int64
		var ruser, rstatus string
		if err := rows.Scan(&rid, &ruser, &rstatus); err != nil {
			rows.Close()
			return nil, err
		}
		allRows = append(allRows, AdminUser{ID: rid, Username: ruser, Status: rstatus})
		if rstatus == "" || rstatus == AdminStatusActive {
			activeCount++
		}
		if rid == id {
			targetFound = true
			targetUsername = ruser
			targetStatus = rstatus
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if !targetFound {
		return nil, ErrNotFound
	}
	actorTrim := strings.TrimSpace(actorUsername)
	var actorMatches []AdminUser
	for _, r := range allRows {
		if strings.EqualFold(r.Username, actorTrim) {
			actorMatches = append(actorMatches, r)
		}
	}
	if targetUsername == actorTrim {
		return nil, ErrSelfLockout
	}
	if actor, aerr := pickUnambiguousAdmin(actorMatches, actorTrim); aerr == nil && actor.ID == id {
		return nil, ErrSelfLockout
	}
	if (targetStatus == "" || targetStatus == AdminStatusActive) && activeCount <= 1 {
		return nil, ErrLastActiveAdmin
	}

	a, err := scanAdminRow(tx.QueryRowContext(ctx, `
		UPDATE admin_users
		SET status = 'disabled',
		    disabled_at = COALESCE(disabled_at, NOW()),
		    session_version = session_version + 1,
		    updated_at = NOW()
		WHERE id = $1
		RETURNING `+adminSelectCols,
		id,
	))
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return a, nil
}

func (s *PostgresStore) EnableAdmin(ctx context.Context, id int64) (*AdminUser, error) {
	// Bump session_version on re-enable too so no pre-disable cookie can ever be restored automatically
	a, err := scanAdminRow(s.db.QueryRowContext(ctx, `
		UPDATE admin_users
		SET status = 'active',
		    disabled_at = NULL,
		    session_version = session_version + 1,
		    updated_at = NOW()
		WHERE id = $1
		RETURNING `+adminSelectCols,
		id,
	))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return a, err
}

func (s *PostgresStore) ResetAdminPassword(ctx context.Context, id int64, passwordHash string) (*AdminUser, error) {
	a, err := scanAdminRow(s.db.QueryRowContext(ctx, `
		UPDATE admin_users
		SET password_hash = $1,
		    password_changed_at = NOW(),
		    session_version = session_version + 1,
		    updated_at = NOW()
		WHERE id = $2
		RETURNING `+adminSelectCols,
		passwordHash, id,
	))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return a, err
}

func (s *PostgresStore) RecordAdminLogin(ctx context.Context, id int64) error {
	_, err := s.db.ExecContext(ctx, `UPDATE admin_users SET last_login_at = NOW() WHERE id = $1`, id)
	return err
}

func (s *PostgresStore) EnsureAdminUser(ctx context.Context, username, passwordHash string) error {
	username = strings.TrimSpace(username)
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return err
	}
	defer tx.Rollback()

	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtext('admin_users_lower:' || LOWER($1)))`, username); err != nil {
		return err
	}
	var existing int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM admin_users WHERE LOWER(username) = LOWER($1)`, username).Scan(&existing); err != nil {
		return err
	}
	if existing > 0 {
		return tx.Commit()
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO admin_users (username, password_hash, role, status, session_version, password_changed_at)
		VALUES ($1, $2, 'admin', 'active', 1, NOW())`,
		username, passwordHash,
	); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *PostgresStore) UpsertAdminUser(ctx context.Context, username, passwordHash string) error {
	username = strings.TrimSpace(username)
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return err
	}
	defer tx.Rollback()

	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtext('admin_users_lower:' || LOWER($1)))`, username); err != nil {
		return err
	}
	rows, err := tx.QueryContext(ctx,
		`SELECT `+adminSelectCols+` FROM admin_users WHERE LOWER(username) = LOWER($1) ORDER BY id ASC FOR UPDATE`,
		username,
	)
	if err != nil {
		return err
	}
	var matches []AdminUser
	for rows.Next() {
		a, err := scanAdminRow(rows)
		if err != nil {
			rows.Close()
			return err
		}
		matches = append(matches, *a)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	if len(matches) == 0 {
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO admin_users (username, password_hash, role, status, session_version, password_changed_at)
			VALUES ($1, $2, 'admin', 'active', 1, NOW())`,
			username, passwordHash,
		); err != nil {
			return err
		}
		return tx.Commit()
	}
	target, err := pickUnambiguousAdmin(matches, username)
	if err != nil {
		return ErrDuplicate
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE admin_users
		SET password_hash = $1,
		    password_changed_at = NOW(),
		    session_version = session_version + 1,
		    updated_at = NOW()
		WHERE id = $2`,
		passwordHash, target.ID,
	); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *PostgresStore) UpdateAdminPassword(ctx context.Context, username, passwordHash string) error {
	username = strings.TrimSpace(username)
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return err
	}
	defer tx.Rollback()

	rows, err := tx.QueryContext(ctx,
		`SELECT `+adminSelectCols+` FROM admin_users WHERE LOWER(username) = LOWER($1) ORDER BY id ASC FOR UPDATE`,
		username,
	)
	if err != nil {
		return err
	}
	var matches []AdminUser
	for rows.Next() {
		a, err := scanAdminRow(rows)
		if err != nil {
			rows.Close()
			return err
		}
		matches = append(matches, *a)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	target, err := pickUnambiguousAdmin(matches, username)
	if err != nil {
		return ErrNotFound
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE admin_users
		SET password_hash = $1,
		    password_changed_at = NOW(),
		    session_version = session_version + 1,
		    updated_at = NOW()
		WHERE id = $2`,
		passwordHash, target.ID,
	); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *PostgresStore) InsertAdminAuditLog(ctx context.Context, entry *AdminAuditLog) error {
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO admin_audit_logs (actor_username, action, target_username, result, reason, client_ip)
		VALUES ($1, $2, $3, $4, $5, $6)`,
		entry.ActorUsername, entry.Action, entry.TargetUsername, entry.Result, entry.Reason, entry.ClientIP,
	)
	return err
}

func (s *PostgresStore) ListAdminAuditLogs(ctx context.Context, search string, limit int) ([]AdminAuditLog, error) {
	if limit <= 0 || limit > 500 {
		limit = 50
	}
	q := `SELECT id, actor_username, action, target_username, result, reason, client_ip, created_at FROM admin_audit_logs`
	var args []any
	argIdx := 1
	if sTrim := strings.TrimSpace(search); sTrim != "" {
		q += fmt.Sprintf(` WHERE actor_username ILIKE $%d OR target_username ILIKE $%d OR action ILIKE $%d OR result ILIKE $%d`, argIdx, argIdx, argIdx, argIdx)
		args = append(args, "%"+sTrim+"%")
		argIdx++
	}
	q += fmt.Sprintf(` ORDER BY created_at DESC, id DESC LIMIT $%d`, argIdx)
	args = append(args, limit)
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var list []AdminAuditLog
	for rows.Next() {
		var l AdminAuditLog
		if err := rows.Scan(&l.ID, &l.ActorUsername, &l.Action, &l.TargetUsername, &l.Result, &l.Reason, &l.ClientIP, &l.CreatedAt); err != nil {
			return nil, err
		}
		list = append(list, l)
	}
	return list, rows.Err()
}

// --- VPN / RADIUS Users ---

func normalizeUserStatus(status string, enabled bool) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case UserStatusArchived:
		return UserStatusArchived, false
	case UserStatusDisabled:
		return UserStatusDisabled, false
	case UserStatusActive:
		return UserStatusActive, true
	default:
		if enabled {
			return UserStatusActive, true
		}
		return UserStatusDisabled, false
	}
}

func (s *PostgresStore) loadUserAttributes(ctx context.Context, userID int64) ([]UserAttribute, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, user_id, attribute_name, attribute_value, op FROM user_attributes WHERE user_id = $1 ORDER BY id ASC`,
		userID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var attrs []UserAttribute
	for rows.Next() {
		var a UserAttribute
		if err := rows.Scan(&a.ID, &a.UserID, &a.AttributeName, &a.AttributeValue, &a.Op); err != nil {
			return nil, err
		}
		attrs = append(attrs, a)
	}
	return attrs, rows.Err()
}

func (s *PostgresStore) CreateUser(ctx context.Context, u *User) (*User, error) {
	if u.AuthSource == "" {
		u.AuthSource = AuthSourceLocal
	}
	u.Status, u.Enabled = normalizeUserStatus(u.Status, u.Enabled)
	if u.Status == UserStatusArchived && u.ArchivedAt == nil {
		now := time.Now().UTC()
		u.ArchivedAt = &now
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	created := *u
	err = tx.QueryRowContext(ctx, `
		INSERT INTO users (
			username, password_hash, auth_source, full_name, email, enabled, status, archived_at,
			framed_ip, session_timeout, idle_timeout, acct_interim_interval,
			max_sessions, class_name, expires_at, notes
		) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)
		RETURNING id, created_at, updated_at`,
		u.Username, u.PasswordHash, u.AuthSource, u.FullName, u.Email, u.Enabled, u.Status, u.ArchivedAt,
		u.FramedIP, u.SessionTimeout, u.IdleTimeout, u.AcctInterimInterval,
		u.MaxSessions, u.ClassName, u.ExpiresAt, u.Notes,
	).Scan(&created.ID, &created.CreatedAt, &created.UpdatedAt)
	if err != nil {
		if isUniqueViolation(err) {
			return nil, ErrDuplicate
		}
		return nil, err
	}

	created.Attributes = nil
	for _, attr := range u.Attributes {
		if strings.TrimSpace(attr.AttributeName) == "" {
			continue
		}
		op := attr.Op
		if op == "" {
			op = "="
		}
		var attrID int64
		if err := tx.QueryRowContext(ctx, `
			INSERT INTO user_attributes (user_id, attribute_name, attribute_value, op)
			VALUES ($1,$2,$3,$4) RETURNING id`,
			created.ID, attr.AttributeName, attr.AttributeValue, op,
		).Scan(&attrID); err != nil {
			return nil, err
		}
		created.Attributes = append(created.Attributes, UserAttribute{
			ID:             attrID,
			UserID:         created.ID,
			AttributeName:  attr.AttributeName,
			AttributeValue: attr.AttributeValue,
			Op:             op,
		})
	}

	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return &created, nil
}

func (s *PostgresStore) UpdateUser(ctx context.Context, u *User) (*User, error) {
	if u.AuthSource == "" {
		u.AuthSource = AuthSourceLocal
	}
	u.Status, u.Enabled = normalizeUserStatus(u.Status, u.Enabled)
	if u.Status == UserStatusArchived && u.ArchivedAt == nil {
		now := time.Now().UTC()
		u.ArchivedAt = &now
	} else if u.Status != UserStatusArchived {
		u.ArchivedAt = nil
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	var updatedAt time.Time
	err = tx.QueryRowContext(ctx, `
		UPDATE users SET
			username = $1,
			password_hash = CASE WHEN $2 <> '' THEN $2 ELSE password_hash END,
			auth_source = $3,
			full_name = $4,
			email = $5,
			enabled = $6,
			status = $7,
			archived_at = $8,
			framed_ip = $9,
			session_timeout = $10,
			idle_timeout = $11,
			acct_interim_interval = $12,
			max_sessions = $13,
			class_name = $14,
			expires_at = $15,
			notes = $16,
			updated_at = NOW()
		WHERE id = $17
		RETURNING updated_at`,
		u.Username, u.PasswordHash, u.AuthSource, u.FullName, u.Email, u.Enabled, u.Status, u.ArchivedAt,
		u.FramedIP, u.SessionTimeout, u.IdleTimeout, u.AcctInterimInterval,
		u.MaxSessions, u.ClassName, u.ExpiresAt, u.Notes, u.ID,
	).Scan(&updatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		if isUniqueViolation(err) {
			return nil, ErrDuplicate
		}
		return nil, err
	}

	if u.Attributes != nil {
		if _, err := tx.ExecContext(ctx, `DELETE FROM user_attributes WHERE user_id = $1`, u.ID); err != nil {
			return nil, err
		}
		for _, attr := range u.Attributes {
			if strings.TrimSpace(attr.AttributeName) == "" {
				continue
			}
			op := attr.Op
			if op == "" {
				op = "="
			}
			if _, err := tx.ExecContext(ctx, `
				INSERT INTO user_attributes (user_id, attribute_name, attribute_value, op)
				VALUES ($1,$2,$3,$4)`,
				u.ID, attr.AttributeName, attr.AttributeValue, op,
			); err != nil {
				return nil, err
			}
		}
	}

	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return s.GetUserByID(ctx, u.ID)
}

func (s *PostgresStore) SetUserStatus(ctx context.Context, id int64, status string) (*User, error) {
	norm, enabled := normalizeUserStatus(status, status == UserStatusActive)
	var archivedAt *time.Time
	if norm == UserStatusArchived {
		now := time.Now().UTC()
		archivedAt = &now
	}
	res, err := s.db.ExecContext(ctx, `
		UPDATE users SET status = $1, enabled = $2, archived_at = $3, updated_at = NOW()
		WHERE id = $4`, norm, enabled, archivedAt, id)
	if err != nil {
		return nil, err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return nil, ErrNotFound
	}
	return s.GetUserByID(ctx, id)
}

func (s *PostgresStore) DeleteUser(ctx context.Context, id int64) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM users WHERE id = $1`, id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func scanUser(scanner interface{ Scan(...any) error }) (*User, error) {
	var u User
	var expiresAt, archivedAt sql.NullTime
	err := scanner.Scan(
		&u.ID, &u.Username, &u.PasswordHash, &u.AuthSource, &u.FullName, &u.Email,
		&u.Enabled, &u.Status, &archivedAt, &u.FramedIP, &u.SessionTimeout, &u.IdleTimeout,
		&u.AcctInterimInterval, &u.MaxSessions, &u.ClassName, &expiresAt, &u.Notes, &u.CreatedAt, &u.UpdatedAt,
	)
	if err != nil {
		return nil, err
	}
	if expiresAt.Valid {
		t := expiresAt.Time
		u.ExpiresAt = &t
	}
	if archivedAt.Valid {
		t := archivedAt.Time
		u.ArchivedAt = &t
	}
	u.Status, u.Enabled = normalizeUserStatus(u.Status, u.Enabled)
	return &u, nil
}

const userSelectCols = `id, username, password_hash, auth_source, full_name, email, enabled, status, archived_at, framed_ip, session_timeout, idle_timeout, acct_interim_interval, max_sessions, class_name, expires_at, notes, created_at, updated_at`

func (s *PostgresStore) GetUserByID(ctx context.Context, id int64) (*User, error) {
	u, err := scanUser(s.db.QueryRowContext(ctx, `SELECT `+userSelectCols+` FROM users WHERE id = $1`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	attrs, err := s.loadUserAttributes(ctx, u.ID)
	if err != nil {
		return nil, err
	}
	u.Attributes = attrs
	return u, nil
}

func (s *PostgresStore) GetUserByUsername(ctx context.Context, username string) (*User, error) {
	u, err := scanUser(s.db.QueryRowContext(ctx, `SELECT `+userSelectCols+` FROM users WHERE LOWER(username) = LOWER($1)`, strings.TrimSpace(username)))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	attrs, err := s.loadUserAttributes(ctx, u.ID)
	if err != nil {
		return nil, err
	}
	u.Attributes = attrs
	return u, nil
}

func (s *PostgresStore) ListUsers(ctx context.Context, search, statusFilter string) ([]User, error) {
	var conds []string
	var args []any

	if q := strings.TrimSpace(search); q != "" {
		args = append(args, "%"+q+"%")
		idx := len(args)
		conds = append(conds, fmt.Sprintf("(username ILIKE $%d OR full_name ILIKE $%d OR email ILIKE $%d OR framed_ip ILIKE $%d)", idx, idx, idx, idx))
	}
	switch strings.ToLower(strings.TrimSpace(statusFilter)) {
	case "", "non_archived":
		conds = append(conds, "status <> 'archived'")
	case "all":
		// no status filter
	case UserStatusActive, UserStatusDisabled, UserStatusArchived:
		args = append(args, strings.ToLower(strings.TrimSpace(statusFilter)))
		conds = append(conds, fmt.Sprintf("status = $%d", len(args)))
	}

	query := `SELECT ` + userSelectCols + ` FROM users`
	if len(conds) > 0 {
		query += ` WHERE ` + strings.Join(conds, " AND ")
	}
	query += ` ORDER BY id DESC`

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var users []User
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		users = append(users, *u)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i := range users {
		attrs, err := s.loadUserAttributes(ctx, users[i].ID)
		if err != nil {
			return nil, err
		}
		users[i].Attributes = attrs
	}
	return users, nil
}

// --- NAS Clients (Secret encrypted with MASTER_KEY) ---

func (s *PostgresStore) CreateNASClient(ctx context.Context, nas *NASClient) (*NASClient, error) {
	if nas.CoAPort <= 0 {
		nas.CoAPort = 3799
	}
	encSecret, err := s.encryptField(nas.Secret, "nas_clients:secret")
	if err != nil {
		return nil, err
	}
	out := *nas
	err = s.db.QueryRowContext(ctx, `
		INSERT INTO nas_clients (name, ip_address, secret, coa_port, description, enabled)
		VALUES ($1,$2,$3,$4,$5,$6)
		RETURNING id, created_at, updated_at`,
		nas.Name, nas.IPAddress, encSecret, nas.CoAPort, nas.Description, nas.Enabled,
	).Scan(&out.ID, &out.CreatedAt, &out.UpdatedAt)
	if err != nil {
		if isUniqueViolation(err) {
			return nil, ErrDuplicate
		}
		return nil, err
	}
	return &out, nil
}

func (s *PostgresStore) UpdateNASClient(ctx context.Context, nas *NASClient) (*NASClient, error) {
	if nas.CoAPort <= 0 {
		nas.CoAPort = 3799
	}
	encSecret, err := s.encryptField(nas.Secret, "nas_clients:secret")
	if err != nil {
		return nil, err
	}
	out := *nas
	err = s.db.QueryRowContext(ctx, `
		UPDATE nas_clients SET name=$1, ip_address=$2, secret=CASE WHEN $3<>'' THEN $3 ELSE secret END, coa_port=$4, description=$5, enabled=$6, updated_at=NOW()
		WHERE id = $7
		RETURNING created_at, updated_at`,
		nas.Name, nas.IPAddress, encSecret, nas.CoAPort, nas.Description, nas.Enabled, nas.ID,
	).Scan(&out.CreatedAt, &out.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		if isUniqueViolation(err) {
			return nil, ErrDuplicate
		}
		return nil, err
	}
	return &out, nil
}

func (s *PostgresStore) DeleteNASClient(ctx context.Context, id int64) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM nas_clients WHERE id = $1`, id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *PostgresStore) GetNASClientByID(ctx context.Context, id int64) (*NASClient, error) {
	var n NASClient
	err := s.db.QueryRowContext(ctx, `
		SELECT id, name, ip_address, secret, coa_port, description, enabled, created_at, updated_at
		FROM nas_clients WHERE id = $1`, id,
	).Scan(&n.ID, &n.Name, &n.IPAddress, &n.Secret, &n.CoAPort, &n.Description, &n.Enabled, &n.CreatedAt, &n.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if n.Secret, err = s.decryptField(n.Secret, "nas_clients:secret"); err != nil {
		return nil, err
	}
	return &n, nil
}

func (s *PostgresStore) ListNASClients(ctx context.Context) ([]NASClient, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, name, ip_address, secret, coa_port, description, enabled, created_at, updated_at
		FROM nas_clients ORDER BY id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var list []NASClient
	for rows.Next() {
		var n NASClient
		if err := rows.Scan(&n.ID, &n.Name, &n.IPAddress, &n.Secret, &n.CoAPort, &n.Description, &n.Enabled, &n.CreatedAt, &n.UpdatedAt); err != nil {
			return nil, err
		}
		if n.Secret, err = s.decryptField(n.Secret, "nas_clients:secret"); err != nil {
			return nil, err
		}
		list = append(list, n)
	}
	return list, rows.Err()
}

func matchIPOrCIDR(rule, targetIP string) bool {
	rule = strings.TrimSpace(rule)
	targetIP = strings.TrimSpace(targetIP)
	if rule == targetIP {
		return true
	}
	parsedTarget := net.ParseIP(targetIP)
	if parsedTarget == nil {
		return false
	}
	if strings.Contains(rule, "/") {
		_, ipNet, err := net.ParseCIDR(rule)
		if err == nil && ipNet.Contains(parsedTarget) {
			return true
		}
		return false
	}
	if parsedRule := net.ParseIP(rule); parsedRule != nil {
		return parsedRule.Equal(parsedTarget)
	}
	return false
}

func (s *PostgresStore) FindNASClientByIP(ctx context.Context, ip string) (*NASClient, error) {
	clients, err := s.ListNASClients(ctx)
	if err != nil {
		return nil, err
	}
	var cidrMatch *NASClient
	for i := range clients {
		c := &clients[i]
		if !c.Enabled {
			continue
		}
		if strings.TrimSpace(c.IPAddress) == strings.TrimSpace(ip) {
			return c, nil
		}
		if cidrMatch == nil && matchIPOrCIDR(c.IPAddress, ip) {
			cidrMatch = c
		}
	}
	if cidrMatch != nil {
		return cidrMatch, nil
	}
	return nil, ErrNotFound
}

// --- Sessions ---

const sessionSelectCols = `id, acct_session_id, client_id, openvpn_cid, username, auth_source, nas_ip, nas_identifier, framed_ip, calling_station_id, class_hex, status, start_time, last_update_time, stop_time, session_time, session_timeout, input_octets, output_octets, terminate_cause, acct_start_pending, pending_terminate_cause`

func scanSession(scanner interface{ Scan(...any) error }) (*Session, error) {
	var sess Session
	var stopTime sql.NullTime
	err := scanner.Scan(
		&sess.ID, &sess.AcctSessionID, &sess.ClientID, &sess.OpenVPNCID, &sess.Username,
		&sess.AuthSource, &sess.NASIP, &sess.NASIdentifier, &sess.FramedIP, &sess.CallingStationID,
		&sess.ClassHex, &sess.Status, &sess.StartTime, &sess.LastUpdateTime, &stopTime,
		&sess.SessionTime, &sess.SessionTimeout, &sess.InputOctets, &sess.OutputOctets, &sess.TerminateCause,
		&sess.AcctStartPending, &sess.PendingTerminateCause,
	)
	if err != nil {
		return nil, err
	}
	if stopTime.Valid {
		t := stopTime.Time
		sess.StopTime = &t
	}
	return &sess, nil
}

func (s *PostgresStore) UpsertAuthSession(ctx context.Context, sess *Session) (*Session, error) {
	_, _ = s.CleanupAbandonedSessions(ctx, DefaultConnectingSessionTTL)
	if strings.TrimSpace(sess.ClientID) == "" {
		// Do not persist uncorrelatable pre-connect rows (e.g. isolated hook tests without untrusted_ip).
		cp := *sess
		return &cp, nil
	}
	if existing, err := s.GetActiveSessionByClientID(ctx, sess.ClientID); err == nil && existing != nil {
		if existing.Status == SessionStatusActive {
			// Only update an active tunnel in-place on TLS renegotiation for the SAME user.
			if strings.EqualFold(existing.Username, sess.Username) {
				_, err = s.db.ExecContext(ctx, `
					UPDATE sessions SET
						username = $1,
						class_hex = CASE WHEN $2 <> '' THEN $2 ELSE class_hex END,
						framed_ip = CASE WHEN $3 <> '' THEN $3 ELSE framed_ip END,
						session_timeout = CASE WHEN $4 > 0 THEN $4 ELSE session_timeout END,
						last_update_time = NOW()
					WHERE id = $5`,
					sess.Username, sess.ClassHex, sess.FramedIP, sess.SessionTimeout, existing.ID,
				)
				if err != nil {
					return nil, err
				}
				return s.GetSessionByAcctID(ctx, existing.AcctSessionID)
			}
		} else if IsPreConnectStatus(existing.Status) {
			_, err = s.db.ExecContext(ctx, `
				UPDATE sessions SET
					status = 'connecting',
					username = $1,
					auth_source = CASE WHEN $2 <> '' THEN $2 ELSE auth_source END,
					class_hex = CASE WHEN $3 <> '' THEN $3 ELSE class_hex END,
					framed_ip = CASE WHEN $4 <> '' THEN $4 ELSE framed_ip END,
					session_timeout = CASE WHEN $5 > 0 THEN $5 ELSE session_timeout END,
					last_update_time = NOW()
				WHERE id = $6`,
				sess.Username, sess.AuthSource, sess.ClassHex, sess.FramedIP, sess.SessionTimeout, existing.ID,
			)
			if err != nil {
				return nil, err
			}
			return s.GetSessionByAcctID(ctx, existing.AcctSessionID)
		}
	}

	if sess.Status == "" || sess.Status == SessionStatusAuthenticating {
		sess.Status = SessionStatusConnecting
	}
	out := *sess
	err := s.db.QueryRowContext(ctx, `
		INSERT INTO sessions (
			acct_session_id, client_id, openvpn_cid, username, auth_source,
			nas_ip, nas_identifier, framed_ip, calling_station_id, class_hex, status, session_timeout
		) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
		ON CONFLICT (acct_session_id) DO UPDATE SET
			username = EXCLUDED.username,
			class_hex = CASE WHEN EXCLUDED.class_hex <> '' THEN EXCLUDED.class_hex ELSE sessions.class_hex END,
			framed_ip = CASE WHEN EXCLUDED.framed_ip <> '' THEN EXCLUDED.framed_ip ELSE sessions.framed_ip END,
			session_timeout = CASE WHEN EXCLUDED.session_timeout > 0 THEN EXCLUDED.session_timeout ELSE sessions.session_timeout END,
			last_update_time = NOW()
		RETURNING id, start_time, last_update_time`,
		sess.AcctSessionID, sess.ClientID, sess.OpenVPNCID, sess.Username, sess.AuthSource,
		sess.NASIP, sess.NASIdentifier, sess.FramedIP, sess.CallingStationID, sess.ClassHex, sess.Status, sess.SessionTimeout,
	).Scan(&out.ID, &out.StartTime, &out.LastUpdateTime)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (s *PostgresStore) StartSession(ctx context.Context, sess *Session) (*Session, error) {
	sess.Status = SessionStatusActive
	out := *sess
	err := s.db.QueryRowContext(ctx, `
		INSERT INTO sessions (
			acct_session_id, client_id, openvpn_cid, username, auth_source,
			nas_ip, nas_identifier, framed_ip, calling_station_id, class_hex, status, session_timeout, acct_start_pending
		) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,'active',$11,$12)
		ON CONFLICT (acct_session_id) DO UPDATE SET
			client_id = CASE WHEN EXCLUDED.client_id <> '' THEN EXCLUDED.client_id ELSE sessions.client_id END,
			openvpn_cid = CASE WHEN EXCLUDED.openvpn_cid <> '' THEN EXCLUDED.openvpn_cid ELSE sessions.openvpn_cid END,
			username = EXCLUDED.username,
			nas_ip = CASE WHEN EXCLUDED.nas_ip <> '' THEN EXCLUDED.nas_ip ELSE sessions.nas_ip END,
			nas_identifier = CASE WHEN EXCLUDED.nas_identifier <> '' THEN EXCLUDED.nas_identifier ELSE sessions.nas_identifier END,
			framed_ip = CASE WHEN EXCLUDED.framed_ip <> '' THEN EXCLUDED.framed_ip ELSE sessions.framed_ip END,
			calling_station_id = CASE WHEN EXCLUDED.calling_station_id <> '' THEN EXCLUDED.calling_station_id ELSE sessions.calling_station_id END,
			class_hex = CASE WHEN EXCLUDED.class_hex <> '' THEN EXCLUDED.class_hex ELSE sessions.class_hex END,
			session_timeout = CASE WHEN EXCLUDED.session_timeout > 0 THEN EXCLUDED.session_timeout ELSE sessions.session_timeout END,
			acct_start_pending = EXCLUDED.acct_start_pending,
			start_time = CASE WHEN sessions.status <> 'active' THEN NOW() ELSE sessions.start_time END,
			status = 'active',
			last_update_time = NOW()
		RETURNING id, start_time, last_update_time`,
		sess.AcctSessionID, sess.ClientID, sess.OpenVPNCID, sess.Username, sess.AuthSource,
		sess.NASIP, sess.NASIdentifier, sess.FramedIP, sess.CallingStationID, sess.ClassHex, sess.SessionTimeout, sess.AcctStartPending,
	).Scan(&out.ID, &out.StartTime, &out.LastUpdateTime)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (s *PostgresStore) UpdateSessionOpenVPNCID(ctx context.Context, acctSessionID, cid string) error {
	cid = strings.TrimSpace(cid)
	if acctSessionID == "" || cid == "" {
		return nil
	}
	_, err := s.db.ExecContext(ctx,
		`UPDATE sessions SET openvpn_cid = $2, last_update_time = NOW() WHERE acct_session_id = $1 AND status = 'active'`,
		acctSessionID, cid,
	)
	return err
}

func (s *PostgresStore) MarkSessionAcctStarted(ctx context.Context, acctSessionID string) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE sessions SET acct_start_pending = FALSE, last_update_time = NOW() WHERE acct_session_id = $1`,
		acctSessionID,
	)
	return err
}

func (s *PostgresStore) SetSessionPendingTerminateCause(ctx context.Context, acctSessionID, cause string) error {
	cause = strings.TrimSpace(cause)
	if acctSessionID == "" || cause == "" {
		return nil
	}
	_, err := s.db.ExecContext(ctx,
		`UPDATE sessions SET pending_terminate_cause = $2, last_update_time = NOW() WHERE acct_session_id = $1 AND status = 'active'`,
		acctSessionID, cause,
	)
	return err
}

func (s *PostgresStore) TransitionActiveSessionToStopped(ctx context.Context, acctSessionID string, sessionTime, inputOctets, outputOctets int64, fallbackCause string) (bool, *Session, error) {
	res, err := s.db.ExecContext(ctx, `
		UPDATE sessions SET
			status = 'stopped',
			stop_time = COALESCE(stop_time, NOW()),
			last_update_time = NOW(),
			session_time = GREATEST(session_time, $2),
			input_octets = GREATEST(input_octets, $3),
			output_octets = GREATEST(output_octets, $4),
			terminate_cause = CASE
				WHEN ($5 = '' OR $5 = 'User-Request') AND pending_terminate_cause <> '' THEN pending_terminate_cause
				WHEN $5 <> '' THEN $5
				WHEN pending_terminate_cause <> '' THEN pending_terminate_cause
				ELSE terminate_cause
			END
		WHERE acct_session_id = $1 AND status = 'active'`,
		acctSessionID, sessionTime, inputOctets, outputOctets, strings.TrimSpace(fallbackCause),
	)
	if err != nil {
		return false, nil, err
	}
	affected, _ := res.RowsAffected()
	finalSess, gerr := s.GetSessionByAcctID(ctx, acctSessionID)
	if gerr != nil {
		return affected > 0, nil, gerr
	}
	return affected > 0, finalSess, nil
}

func (s *PostgresStore) UpdateSessionInterim(ctx context.Context, acctSessionID string, framedIP string, sessionTime, inputOctets, outputOctets int64) error {
	_, err := s.db.ExecContext(ctx, `
		UPDATE sessions SET
			framed_ip = CASE WHEN $2 <> '' THEN $2 ELSE framed_ip END,
			session_time = GREATEST(session_time, $3),
			input_octets = GREATEST(input_octets, $4),
			output_octets = GREATEST(output_octets, $5),
			status = 'active',
			last_update_time = NOW()
		WHERE acct_session_id = $1 AND status <> 'stopped'`,
		acctSessionID, framedIP, sessionTime, inputOctets, outputOctets,
	)
	return err
}

func (s *PostgresStore) StopSession(ctx context.Context, acctSessionID string, sessionTime, inputOctets, outputOctets int64, terminateCause string) error {
	_, err := s.db.ExecContext(ctx, `
		UPDATE sessions SET
			status = 'stopped',
			stop_time = COALESCE(stop_time, NOW()),
			last_update_time = NOW(),
			session_time = GREATEST(session_time, $2),
			input_octets = GREATEST(input_octets, $3),
			output_octets = GREATEST(output_octets, $4),
			terminate_cause = CASE WHEN $5 <> '' THEN $5 ELSE terminate_cause END
		WHERE acct_session_id = $1`,
		acctSessionID, sessionTime, inputOctets, outputOctets, terminateCause,
	)
	return err
}

func (s *PostgresStore) GetSessionByAcctID(ctx context.Context, acctSessionID string) (*Session, error) {
	sess, err := scanSession(s.db.QueryRowContext(ctx,
		`SELECT `+sessionSelectCols+` FROM sessions WHERE acct_session_id = $1`, acctSessionID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return sess, err
}

func (s *PostgresStore) GetActiveSessionByClientID(ctx context.Context, clientID string) (*Session, error) {
	clientID = strings.TrimSpace(clientID)
	if clientID == "" {
		return nil, ErrNotFound
	}
	maxAgeMs := DefaultConnectingSessionTTL.Milliseconds()
	sess, err := scanSession(s.db.QueryRowContext(ctx, `
		SELECT `+sessionSelectCols+` FROM sessions
		WHERE client_id = $1
		  AND (
		    status = 'active'
		    OR (status IN ('connecting', 'authenticating') AND last_update_time >= NOW() - ($2 * INTERVAL '1 millisecond'))
		  )
		ORDER BY CASE WHEN status = 'active' THEN 0 ELSE 1 END, start_time DESC
		LIMIT 1`, clientID, maxAgeMs))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return sess, err
}

func (s *PostgresStore) GetLiveSessionByClientID(ctx context.Context, clientID string) (*Session, error) {
	clientID = strings.TrimSpace(clientID)
	if clientID == "" {
		return nil, ErrNotFound
	}
	sess, err := scanSession(s.db.QueryRowContext(ctx, `
		SELECT `+sessionSelectCols+` FROM sessions
		WHERE client_id = $1 AND status = 'active'
		ORDER BY start_time DESC
		LIMIT 1`, clientID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return sess, err
}

func (s *PostgresStore) FindActiveSessions(ctx context.Context, acctSessionID, username, framedIP string) ([]Session, error) {
	var conds []string
	var args []any
	// Pre-connect (connecting/authenticating) rows have no live OpenVPN tunnel and must never be targeted by DAS/interim sync.
	conds = append(conds, "status = 'active'")
	if acctSessionID != "" {
		args = append(args, acctSessionID)
		conds = append(conds, fmt.Sprintf("acct_session_id = $%d", len(args)))
	}
	if username != "" {
		args = append(args, username)
		conds = append(conds, fmt.Sprintf("username = $%d", len(args)))
	}
	if framedIP != "" {
		args = append(args, framedIP)
		conds = append(conds, fmt.Sprintf("framed_ip = $%d", len(args)))
	}
	q := `SELECT ` + sessionSelectCols + ` FROM sessions WHERE ` + strings.Join(conds, " AND ") + ` ORDER BY start_time DESC`
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var list []Session
	for rows.Next() {
		sess, err := scanSession(rows)
		if err != nil {
			return nil, err
		}
		list = append(list, *sess)
	}
	return list, rows.Err()
}

func (s *PostgresStore) CountActiveSessionsByUser(ctx context.Context, username string) (int, error) {
	var cnt int
	err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM sessions WHERE username = $1 AND status = 'active'`, username,
	).Scan(&cnt)
	return cnt, err
}

func (s *PostgresStore) ListSessions(ctx context.Context, filter SessionFilter) ([]Session, error) {
	var conds []string
	var args []any
	if filter.Status != "" {
		if IsPreConnectStatus(filter.Status) {
			conds = append(conds, "status IN ('connecting', 'authenticating')")
		} else {
			args = append(args, filter.Status)
			conds = append(conds, fmt.Sprintf("status = $%d", len(args)))
		}
	}
	if filter.Username != "" {
		args = append(args, "%"+filter.Username+"%")
		conds = append(conds, fmt.Sprintf("username ILIKE $%d", len(args)))
	}
	if filter.AcctSessionID != "" {
		args = append(args, filter.AcctSessionID)
		conds = append(conds, fmt.Sprintf("acct_session_id = $%d", len(args)))
	}
	if filter.FramedIP != "" {
		args = append(args, filter.FramedIP)
		conds = append(conds, fmt.Sprintf("framed_ip = $%d", len(args)))
	}
	if filter.ClientID != "" {
		args = append(args, filter.ClientID)
		conds = append(conds, fmt.Sprintf("client_id = $%d", len(args)))
	}
	if filter.NASIP != "" {
		args = append(args, filter.NASIP)
		conds = append(conds, fmt.Sprintf("nas_ip = $%d", len(args)))
	}

	q := `SELECT ` + sessionSelectCols + ` FROM sessions`
	if len(conds) > 0 {
		q += ` WHERE ` + strings.Join(conds, " AND ")
	}
	q += ` ORDER BY start_time DESC`
	limit := filter.Limit
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	args = append(args, limit)
	q += fmt.Sprintf(" LIMIT $%d", len(args))

	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var list []Session
	for rows.Next() {
		sess, err := scanSession(rows)
		if err != nil {
			return nil, err
		}
		list = append(list, *sess)
	}
	return list, rows.Err()
}

func (s *PostgresStore) DeleteSessionByAcctID(ctx context.Context, acctSessionID string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE acct_session_id = $1`, acctSessionID)
	return err
}

func (s *PostgresStore) DeleteSessionByClientID(ctx context.Context, clientID string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE client_id = $1`, clientID)
	return err
}

func (s *PostgresStore) CleanupAbandonedSessions(ctx context.Context, maxAge time.Duration) (int64, error) {
	if maxAge <= 0 {
		maxAge = DefaultConnectingSessionTTL
	}
	_, _ = s.db.ExecContext(ctx, `DELETE FROM auth_challenges WHERE expires_at < NOW()`)
	res, err := s.db.ExecContext(ctx, `
		DELETE FROM sessions
		WHERE status IN ('connecting', 'authenticating')
		  AND (client_id = '' OR last_update_time < NOW() - ($1 * INTERVAL '1 millisecond'))`,
		maxAge.Milliseconds(),
	)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return n, nil
}

// --- Auth Challenges (single-use opaque RADIUS State for OpenVPN CRV1 code mode) ---

func (s *PostgresStore) CreateAuthChallenge(ctx context.Context, ch *AuthChallenge) error {
	_, _ = s.db.ExecContext(ctx, `DELETE FROM auth_challenges WHERE expires_at < NOW()`)
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO auth_challenges (state_id, username, client_id, radius_state, prompt, echo, expires_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7)
		ON CONFLICT (state_id) DO UPDATE SET
			radius_state = EXCLUDED.radius_state,
			prompt = EXCLUDED.prompt,
			echo = EXCLUDED.echo,
			expires_at = EXCLUDED.expires_at`,
		ch.StateID, ch.Username, ch.ClientID, ch.RadiusState, ch.Prompt, ch.Echo, ch.ExpiresAt,
	)
	return err
}

func (s *PostgresStore) ConsumeAuthChallenge(ctx context.Context, stateID, username string) (*AuthChallenge, error) {
	var ch AuthChallenge
	err := s.db.QueryRowContext(ctx, `
		DELETE FROM auth_challenges
		WHERE state_id = $1 AND username = $2 AND expires_at > NOW()
		RETURNING state_id, username, client_id, radius_state, prompt, echo, expires_at, created_at`,
		stateID, username,
	).Scan(&ch.StateID, &ch.Username, &ch.ClientID, &ch.RadiusState, &ch.Prompt, &ch.Echo, &ch.ExpiresAt, &ch.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &ch, nil
}

// --- Auth Logs ---

func (s *PostgresStore) InsertAuthLog(ctx context.Context, l *AuthLog) error {
	return s.db.QueryRowContext(ctx, `
		INSERT INTO auth_logs (username, auth_source, nas_ip, calling_station_id, reply, reason)
		VALUES ($1,$2,$3,$4,$5,$6)
		RETURNING id, created_at`,
		l.Username, l.AuthSource, l.NASIP, l.CallingStationID, l.Reply, l.Reason,
	).Scan(&l.ID, &l.CreatedAt)
}

func (s *PostgresStore) ListAuthLogs(ctx context.Context, username string, limit int) ([]AuthLog, error) {
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	var rows *sql.Rows
	var err error
	if strings.TrimSpace(username) != "" {
		rows, err = s.db.QueryContext(ctx, `
			SELECT id, username, auth_source, nas_ip, calling_station_id, reply, reason, created_at
			FROM auth_logs WHERE username ILIKE $1 ORDER BY created_at DESC LIMIT $2`,
			"%"+strings.TrimSpace(username)+"%", limit,
		)
	} else {
		rows, err = s.db.QueryContext(ctx, `
			SELECT id, username, auth_source, nas_ip, calling_station_id, reply, reason, created_at
			FROM auth_logs ORDER BY created_at DESC LIMIT $1`, limit,
		)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var logs []AuthLog
	for rows.Next() {
		var l AuthLog
		if err := rows.Scan(&l.ID, &l.Username, &l.AuthSource, &l.NASIP, &l.CallingStationID, &l.Reply, &l.Reason, &l.CreatedAt); err != nil {
			return nil, err
		}
		logs = append(logs, l)
	}
	return logs, rows.Err()
}

// --- PKI / PQC Certificates (Private keys encrypted at rest with MASTER_KEY) ---

func (s *PostgresStore) SaveCA(ctx context.Context, ca *PKICA) (*PKICA, error) {
	encKey, err := s.encryptField(ca.KeyPEM, "pki_ca:key_pem")
	if err != nil {
		return nil, err
	}
	encTLSCrypt, err := s.encryptField(ca.TLSCryptKey, "pki_ca:tls_crypt_key")
	if err != nil {
		return nil, err
	}
	out := *ca
	err = s.db.QueryRowContext(ctx, `
		INSERT INTO pki_ca (name, algorithm, subject, serial, cert_pem, key_pem, tls_crypt_key, valid_from, valid_to)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
		RETURNING id, created_at`,
		ca.Name, ca.Algorithm, ca.Subject, ca.Serial, ca.CertPEM, encKey, encTLSCrypt, ca.ValidFrom, ca.ValidTo,
	).Scan(&out.ID, &out.CreatedAt)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (s *PostgresStore) GetActiveCA(ctx context.Context) (*PKICA, error) {
	var ca PKICA
	err := s.db.QueryRowContext(ctx, `
		SELECT id, name, algorithm, subject, serial, cert_pem, key_pem, tls_crypt_key, valid_from, valid_to, created_at
		FROM pki_ca ORDER BY id DESC LIMIT 1`,
	).Scan(&ca.ID, &ca.Name, &ca.Algorithm, &ca.Subject, &ca.Serial, &ca.CertPEM, &ca.KeyPEM, &ca.TLSCryptKey, &ca.ValidFrom, &ca.ValidTo, &ca.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if ca.KeyPEM, err = s.decryptField(ca.KeyPEM, "pki_ca:key_pem"); err != nil {
		return nil, err
	}
	if ca.TLSCryptKey, err = s.decryptField(ca.TLSCryptKey, "pki_ca:tls_crypt_key"); err != nil {
		return nil, err
	}
	return &ca, nil
}

const certSelectCols = `id, user_id, username, cert_type, common_name, algorithm, serial, fingerprint, cert_pem, key_pem, status, revoked_at, revoke_reason, valid_from, valid_to, created_at`

func (s *PostgresStore) scanCert(scanner interface{ Scan(...any) error }) (*Certificate, error) {
	var c Certificate
	var userID sql.NullInt64
	var revokedAt sql.NullTime
	err := scanner.Scan(
		&c.ID, &userID, &c.Username, &c.CertType, &c.CommonName, &c.Algorithm,
		&c.Serial, &c.Fingerprint, &c.CertPEM, &c.KeyPEM, &c.Status, &revokedAt,
		&c.RevokeReason, &c.ValidFrom, &c.ValidTo, &c.CreatedAt,
	)
	if err != nil {
		return nil, err
	}
	if userID.Valid {
		v := userID.Int64
		c.UserID = &v
	}
	if revokedAt.Valid {
		t := revokedAt.Time
		c.RevokedAt = &t
	}
	if c.KeyPEM, err = s.decryptField(c.KeyPEM, "certificates:key_pem"); err != nil {
		return nil, err
	}
	return &c, nil
}

func (s *PostgresStore) CreateCertificate(ctx context.Context, cert *Certificate) (*Certificate, error) {
	if cert.Status == "" {
		cert.Status = CertStatusActive
	}
	encKey, err := s.encryptField(cert.KeyPEM, "certificates:key_pem")
	if err != nil {
		return nil, err
	}
	out := *cert
	err = s.db.QueryRowContext(ctx, `
		INSERT INTO certificates (
			user_id, username, cert_type, common_name, algorithm, serial,
			fingerprint, cert_pem, key_pem, status, valid_from, valid_to
		) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
		RETURNING id, created_at`,
		cert.UserID, cert.Username, cert.CertType, cert.CommonName, cert.Algorithm, cert.Serial,
		cert.Fingerprint, cert.CertPEM, encKey, cert.Status, cert.ValidFrom, cert.ValidTo,
	).Scan(&out.ID, &out.CreatedAt)
	if err != nil {
		if isUniqueViolation(err) {
			return nil, ErrDuplicate
		}
		return nil, err
	}
	return &out, nil
}

func (s *PostgresStore) GetCertificateByID(ctx context.Context, id int64) (*Certificate, error) {
	c, err := s.scanCert(s.db.QueryRowContext(ctx, `SELECT `+certSelectCols+` FROM certificates WHERE id = $1`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return c, err
}

const certListCols = `id, user_id, username, cert_type, common_name, algorithm, serial, fingerprint, cert_pem, status, revoked_at, revoke_reason, valid_from, valid_to, created_at`

func scanCertMetadata(scanner interface{ Scan(...any) error }) (*Certificate, error) {
	var c Certificate
	var userID sql.NullInt64
	var revokedAt sql.NullTime
	err := scanner.Scan(
		&c.ID, &userID, &c.Username, &c.CertType, &c.CommonName, &c.Algorithm,
		&c.Serial, &c.Fingerprint, &c.CertPEM, &c.Status, &revokedAt,
		&c.RevokeReason, &c.ValidFrom, &c.ValidTo, &c.CreatedAt,
	)
	if err != nil {
		return nil, err
	}
	if userID.Valid {
		v := userID.Int64
		c.UserID = &v
	}
	if revokedAt.Valid {
		t := revokedAt.Time
		c.RevokedAt = &t
	}
	return &c, nil
}

func (s *PostgresStore) ListCertificates(ctx context.Context, certType, username string) ([]Certificate, error) {
	var conds []string
	var args []any
	if certType != "" {
		args = append(args, certType)
		conds = append(conds, fmt.Sprintf("cert_type = $%d", len(args)))
	}
	if username != "" {
		args = append(args, "%"+username+"%")
		conds = append(conds, fmt.Sprintf("(username ILIKE $%d OR common_name ILIKE $%d)", len(args), len(args)))
	}
	q := `SELECT ` + certListCols + ` FROM certificates`
	if len(conds) > 0 {
		q += ` WHERE ` + strings.Join(conds, " AND ")
	}
	q += ` ORDER BY id DESC LIMIT 500`
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var list []Certificate
	for rows.Next() {
		c, err := scanCertMetadata(rows)
		if err != nil {
			return nil, err
		}
		list = append(list, *c)
	}
	return list, rows.Err()
}

func (s *PostgresStore) RevokeCertificate(ctx context.Context, id int64, reason string) error {
	res, err := s.db.ExecContext(ctx, `
		UPDATE certificates SET status = 'revoked', revoked_at = NOW(), revoke_reason = $2
		WHERE id = $1`, id, reason,
	)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *PostgresStore) ListRevokedCertificates(ctx context.Context) ([]Certificate, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+certListCols+` FROM certificates WHERE status = 'revoked' ORDER BY revoked_at ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var list []Certificate
	for rows.Next() {
		c, err := scanCertMetadata(rows)
		if err != nil {
			return nil, err
		}
		list = append(list, *c)
	}
	return list, rows.Err()
}

// --- App Settings ---

func (s *PostgresStore) GetSetting(ctx context.Context, key string) (string, error) {
	var val string
	err := s.db.QueryRowContext(ctx, `SELECT value FROM app_settings WHERE key = $1`, key).Scan(&val)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	return val, err
}

func (s *PostgresStore) SetSetting(ctx context.Context, key, value string) error {
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO app_settings (key, value, updated_at) VALUES ($1, $2, NOW())
		ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = NOW()`,
		key, value,
	)
	return err
}

// --- Dashboard Stats ---

func (s *PostgresStore) GetDashboardStats(ctx context.Context) (*DashboardStats, error) {
	var st DashboardStats
	if err := s.db.QueryRowContext(ctx, `
		SELECT
			(SELECT COUNT(*) FROM users WHERE status <> 'archived'),
			(SELECT COUNT(*) FROM users WHERE status = 'active'),
			(SELECT COUNT(*) FROM users WHERE status = 'disabled'),
			(SELECT COUNT(*) FROM users WHERE status = 'archived'),
			(SELECT COUNT(*) FROM users WHERE auth_source = 'ldap' AND status <> 'archived'),
			(SELECT COUNT(*) FROM sessions WHERE status = 'active'),
			(SELECT COUNT(*) FROM certificates WHERE status = 'active'),
			(SELECT COUNT(*) FROM certificates WHERE status = 'active' AND (algorithm ILIKE 'ML-DSA%' OR algorithm ILIKE 'SLH-DSA%')),
			(SELECT COUNT(*) FROM auth_logs WHERE reply = 'Access-Accept' AND created_at > NOW() - INTERVAL '24 hours'),
			(SELECT COUNT(*) FROM auth_logs WHERE reply = 'Access-Reject' AND created_at > NOW() - INTERVAL '24 hours'),
			(SELECT COALESCE(SUM(input_octets), 0) FROM sessions),
			(SELECT COALESCE(SUM(output_octets), 0) FROM sessions)
	`).Scan(
		&st.TotalUsers, &st.EnabledUsers, &st.DisabledUsers, &st.ArchivedUsers, &st.LDAPUsers,
		&st.ActiveSessions, &st.ActiveCerts, &st.PQCCerts, &st.AuthAccept24h, &st.AuthReject24h,
		&st.TotalInputOctets, &st.TotalOutputOctets,
	); err != nil {
		return nil, err
	}
	return &st, nil
}
