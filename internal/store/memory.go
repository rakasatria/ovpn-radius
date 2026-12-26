package store

import (
	"context"
	"sort"
	"strings"
	"sync"
	"time"
)

// MemoryStore is a thread-safe in-memory implementation of Store for unit & integration tests (and demo/screenshot mode).
type MemoryStore struct {
	mu             sync.RWMutex
	nextID         int64
	admins         map[int64]AdminUser
	adminAuditLogs []AdminAuditLog
	users          map[int64]User
	nas            map[int64]NASClient
	sessions       map[string]Session // keyed by acct_session_id
	challenges     map[string]AuthChallenge
	authLogs       []AuthLog
	cas            []PKICA
	certs          map[int64]Certificate
	settings       map[string]string
}

func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		nextID:     1,
		admins:     make(map[int64]AdminUser),
		users:      make(map[int64]User),
		nas:        make(map[int64]NASClient),
		sessions:   make(map[string]Session),
		challenges: make(map[string]AuthChallenge),
		certs:      make(map[int64]Certificate),
		settings:   make(map[string]string),
	}
}

func (m *MemoryStore) allocID() int64 {
	id := m.nextID
	m.nextID++
	return id
}

func (m *MemoryStore) Close() error                    { return nil }
func (m *MemoryStore) Migrate(ctx context.Context) error { return nil }

func cloneAdmin(a AdminUser) AdminUser {
	cp := a
	if a.LastLoginAt != nil {
		t := *a.LastLoginAt
		cp.LastLoginAt = &t
	}
	if a.DisabledAt != nil {
		t := *a.DisabledAt
		cp.DisabledAt = &t
	}
	if a.PasswordChangedAt != nil {
		t := *a.PasswordChangedAt
		cp.PasswordChangedAt = &t
	}
	if cp.Status == "" {
		cp.Status = AdminStatusActive
	}
	if cp.Role == "" {
		cp.Role = "admin"
	}
	if cp.SessionVersion <= 0 {
		cp.SessionVersion = 1
	}
	return cp
}

func (m *MemoryStore) HasAdminUser(ctx context.Context) (bool, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.admins) > 0, nil
}

func (m *MemoryStore) GetAdminByID(ctx context.Context, id int64) (*AdminUser, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	a, ok := m.admins[id]
	if !ok {
		return nil, ErrNotFound
	}
	cp := cloneAdmin(a)
	return &cp, nil
}

func (m *MemoryStore) GetAdminByUsername(ctx context.Context, username string) (*AdminUser, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	target := strings.TrimSpace(username)
	var matches []AdminUser
	for _, a := range m.admins {
		if strings.EqualFold(a.Username, target) {
			matches = append(matches, a)
		}
	}
	return pickUnambiguousAdmin(matches, target)
}

func (m *MemoryStore) ListAdmins(ctx context.Context, search string) ([]AdminUser, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	q := strings.ToLower(strings.TrimSpace(search))
	var list []AdminUser
	for _, a := range m.admins {
		cp := cloneAdmin(a)
		if q != "" &&
			!strings.Contains(strings.ToLower(cp.Username), q) &&
			!strings.Contains(strings.ToLower(cp.Role), q) &&
			!strings.Contains(strings.ToLower(cp.Status), q) {
			continue
		}
		list = append(list, cp)
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].Status != list[j].Status {
			return list[i].Status == AdminStatusActive
		}
		return strings.ToLower(list[i].Username) < strings.ToLower(list[j].Username)
	})
	return list, nil
}

func (m *MemoryStore) CreateAdmin(ctx context.Context, username, passwordHash, role string) (*AdminUser, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	username = strings.TrimSpace(username)
	for _, existing := range m.admins {
		if strings.EqualFold(existing.Username, username) {
			return nil, ErrDuplicate
		}
	}
	role = strings.TrimSpace(strings.ToLower(role))
	if role == "" {
		role = "admin"
	}
	now := time.Now().UTC()
	pwAt := now
	a := AdminUser{
		ID:                m.allocID(),
		Username:          username,
		PasswordHash:      passwordHash,
		Role:              role,
		Status:            AdminStatusActive,
		SessionVersion:    1,
		PasswordChangedAt: &pwAt,
		CreatedAt:         now,
		UpdatedAt:         now,
	}
	m.admins[a.ID] = a
	cp := cloneAdmin(a)
	return &cp, nil
}

// SeedLegacyAdmin inserts an administrator enforcing only legacy case-sensitive username uniqueness,
// allowing unit tests to reproduce pre-v0.2.1 PostgreSQL rows like "Sam" and "sam".
func (m *MemoryStore) SeedLegacyAdmin(ctx context.Context, username, passwordHash, role, status string) (*AdminUser, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	username = strings.TrimSpace(username)
	for _, existing := range m.admins {
		if existing.Username == username {
			return nil, ErrDuplicate
		}
	}
	role = strings.TrimSpace(strings.ToLower(role))
	if role == "" {
		role = "admin"
	}
	status = strings.TrimSpace(strings.ToLower(status))
	if status == "" {
		status = AdminStatusActive
	}
	now := time.Now().UTC()
	pwAt := now
	a := AdminUser{
		ID:                m.allocID(),
		Username:          username,
		PasswordHash:      passwordHash,
		Role:              role,
		Status:            status,
		SessionVersion:    1,
		PasswordChangedAt: &pwAt,
		CreatedAt:         now,
		UpdatedAt:         now,
	}
	if status == AdminStatusDisabled {
		d := now
		a.DisabledAt = &d
	}
	m.admins[a.ID] = a
	cp := cloneAdmin(a)
	return &cp, nil
}

func (m *MemoryStore) BootstrapFirstAdmin(ctx context.Context, username, passwordHash, role, settingKey, settingValue string) (*AdminUser, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.admins) > 0 {
		return nil, ErrDuplicate
	}
	username = strings.TrimSpace(username)
	role = strings.TrimSpace(strings.ToLower(role))
	if role == "" {
		role = "admin"
	}
	now := time.Now().UTC()
	pwAt := now
	a := AdminUser{
		ID:                m.allocID(),
		Username:          username,
		PasswordHash:      passwordHash,
		Role:              role,
		Status:            AdminStatusActive,
		SessionVersion:    1,
		PasswordChangedAt: &pwAt,
		CreatedAt:         now,
		UpdatedAt:         now,
	}
	m.admins[a.ID] = a
	if strings.TrimSpace(settingKey) != "" {
		m.settings[settingKey] = settingValue
	}
	cp := cloneAdmin(a)
	return &cp, nil
}

func (m *MemoryStore) DisableAdmin(ctx context.Context, id int64, actorUsername string) (*AdminUser, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	target, ok := m.admins[id]
	if !ok {
		return nil, ErrNotFound
	}
	actorTrim := strings.TrimSpace(actorUsername)
	if target.Username == actorTrim {
		return nil, ErrSelfLockout
	}
	var actorMatches []AdminUser
	activeCount := 0
	for _, a := range m.admins {
		if a.Status == "" || a.Status == AdminStatusActive {
			activeCount++
		}
		if strings.EqualFold(a.Username, actorTrim) {
			actorMatches = append(actorMatches, a)
		}
	}
	if actor, aerr := pickUnambiguousAdmin(actorMatches, actorTrim); aerr == nil && actor.ID == id {
		return nil, ErrSelfLockout
	}
	if (target.Status == "" || target.Status == AdminStatusActive) && activeCount <= 1 {
		return nil, ErrLastActiveAdmin
	}
	now := time.Now().UTC()
	if target.DisabledAt == nil {
		t := now
		target.DisabledAt = &t
	}
	target.Status = AdminStatusDisabled
	target.SessionVersion++
	target.UpdatedAt = now
	m.admins[id] = target
	cp := cloneAdmin(target)
	return &cp, nil
}

func (m *MemoryStore) EnableAdmin(ctx context.Context, id int64) (*AdminUser, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	target, ok := m.admins[id]
	if !ok {
		return nil, ErrNotFound
	}
	target.Status = AdminStatusActive
	target.DisabledAt = nil
	target.SessionVersion++
	target.UpdatedAt = time.Now().UTC()
	m.admins[id] = target
	cp := cloneAdmin(target)
	return &cp, nil
}

func (m *MemoryStore) ResetAdminPassword(ctx context.Context, id int64, passwordHash string) (*AdminUser, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	target, ok := m.admins[id]
	if !ok {
		return nil, ErrNotFound
	}
	now := time.Now().UTC()
	pwAt := now
	target.PasswordHash = passwordHash
	target.PasswordChangedAt = &pwAt
	target.SessionVersion++
	target.UpdatedAt = now
	m.admins[id] = target
	cp := cloneAdmin(target)
	return &cp, nil
}

func (m *MemoryStore) RecordAdminLogin(ctx context.Context, id int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	target, ok := m.admins[id]
	if !ok {
		return ErrNotFound
	}
	now := time.Now().UTC()
	target.LastLoginAt = &now
	m.admins[id] = target
	return nil
}

func (m *MemoryStore) EnsureAdminUser(ctx context.Context, username, passwordHash string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	username = strings.TrimSpace(username)
	for _, existing := range m.admins {
		if strings.EqualFold(existing.Username, username) {
			return nil
		}
	}
	now := time.Now().UTC()
	pwAt := now
	id := m.allocID()
	m.admins[id] = AdminUser{
		ID:                id,
		Username:          username,
		PasswordHash:      passwordHash,
		Role:              "admin",
		Status:            AdminStatusActive,
		SessionVersion:    1,
		PasswordChangedAt: &pwAt,
		CreatedAt:         now,
		UpdatedAt:         now,
	}
	return nil
}

func (m *MemoryStore) UpsertAdminUser(ctx context.Context, username, passwordHash string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	username = strings.TrimSpace(username)
	now := time.Now().UTC()
	pwAt := now
	var matches []AdminUser
	for _, existing := range m.admins {
		if strings.EqualFold(existing.Username, username) {
			matches = append(matches, existing)
		}
	}
	if len(matches) == 0 {
		id := m.allocID()
		m.admins[id] = AdminUser{
			ID:                id,
			Username:          username,
			PasswordHash:      passwordHash,
			Role:              "admin",
			Status:            AdminStatusActive,
			SessionVersion:    1,
			PasswordChangedAt: &pwAt,
			CreatedAt:         now,
			UpdatedAt:         now,
		}
		return nil
	}
	target, err := pickUnambiguousAdmin(matches, username)
	if err != nil {
		return ErrDuplicate
	}
	existing := m.admins[target.ID]
	existing.PasswordHash = passwordHash
	existing.PasswordChangedAt = &pwAt
	existing.SessionVersion++
	existing.UpdatedAt = now
	m.admins[target.ID] = existing
	return nil
}

func (m *MemoryStore) UpdateAdminPassword(ctx context.Context, username, passwordHash string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	username = strings.TrimSpace(username)
	now := time.Now().UTC()
	pwAt := now
	var matches []AdminUser
	for _, a := range m.admins {
		if strings.EqualFold(a.Username, username) {
			matches = append(matches, a)
		}
	}
	target, err := pickUnambiguousAdmin(matches, username)
	if err != nil {
		return ErrNotFound
	}
	a := m.admins[target.ID]
	a.PasswordHash = passwordHash
	a.PasswordChangedAt = &pwAt
	a.SessionVersion++
	a.UpdatedAt = now
	m.admins[target.ID] = a
	return nil
}

func (m *MemoryStore) InsertAdminAuditLog(ctx context.Context, entry *AdminAuditLog) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := *entry
	cp.ID = m.allocID()
	if cp.CreatedAt.IsZero() {
		cp.CreatedAt = time.Now().UTC()
	}
	m.adminAuditLogs = append(m.adminAuditLogs, cp)
	return nil
}

func (m *MemoryStore) ListAdminAuditLogs(ctx context.Context, search string, limit int) ([]AdminAuditLog, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if limit <= 0 || limit > 500 {
		limit = 50
	}
	q := strings.ToLower(strings.TrimSpace(search))
	var out []AdminAuditLog
	for i := len(m.adminAuditLogs) - 1; i >= 0; i-- {
		l := m.adminAuditLogs[i]
		if q != "" &&
			!strings.Contains(strings.ToLower(l.ActorUsername), q) &&
			!strings.Contains(strings.ToLower(l.TargetUsername), q) &&
			!strings.Contains(strings.ToLower(l.Action), q) &&
			!strings.Contains(strings.ToLower(l.Result), q) {
			continue
		}
		out = append(out, l)
		if len(out) >= limit {
			break
		}
	}
	return out, nil
}

func cloneUser(u User) User {
	cp := u
	if u.Attributes != nil {
		cp.Attributes = make([]UserAttribute, len(u.Attributes))
		copy(cp.Attributes, u.Attributes)
	}
	if u.ExpiresAt != nil {
		t := *u.ExpiresAt
		cp.ExpiresAt = &t
	}
	if u.ArchivedAt != nil {
		t := *u.ArchivedAt
		cp.ArchivedAt = &t
	}
	return cp
}

func (m *MemoryStore) CreateUser(ctx context.Context, u *User) (*User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, existing := range m.users {
		if existing.Username == u.Username {
			return nil, ErrDuplicate
		}
	}
	now := time.Now().UTC()
	cp := cloneUser(*u)
	cp.ID = m.allocID()
	if cp.AuthSource == "" {
		cp.AuthSource = AuthSourceLocal
	}
	cp.Status, cp.Enabled = normalizeUserStatus(cp.Status, cp.Enabled)
	if cp.Status == UserStatusArchived && cp.ArchivedAt == nil {
		t := now
		cp.ArchivedAt = &t
	}
	cp.CreatedAt = now
	cp.UpdatedAt = now
	for i := range cp.Attributes {
		cp.Attributes[i].ID = m.allocID()
		cp.Attributes[i].UserID = cp.ID
		if cp.Attributes[i].Op == "" {
			cp.Attributes[i].Op = "="
		}
	}
	m.users[cp.ID] = cp
	out := cloneUser(cp)
	return &out, nil
}

func (m *MemoryStore) UpdateUser(ctx context.Context, u *User) (*User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	existing, ok := m.users[u.ID]
	if !ok {
		return nil, ErrNotFound
	}
	for id, other := range m.users {
		if id != u.ID && other.Username == u.Username {
			return nil, ErrDuplicate
		}
	}
	cp := cloneUser(*u)
	if cp.PasswordHash == "" {
		cp.PasswordHash = existing.PasswordHash
	}
	if cp.AuthSource == "" {
		cp.AuthSource = AuthSourceLocal
	}
	cp.Status, cp.Enabled = normalizeUserStatus(cp.Status, cp.Enabled)
	if cp.Status == UserStatusArchived && cp.ArchivedAt == nil {
		now := time.Now().UTC()
		cp.ArchivedAt = &now
	} else if cp.Status != UserStatusArchived {
		cp.ArchivedAt = nil
	}
	if cp.Attributes == nil {
		cp.Attributes = existing.Attributes
	} else {
		for i := range cp.Attributes {
			if cp.Attributes[i].ID == 0 {
				cp.Attributes[i].ID = m.allocID()
			}
			cp.Attributes[i].UserID = cp.ID
			if cp.Attributes[i].Op == "" {
				cp.Attributes[i].Op = "="
			}
		}
	}
	cp.CreatedAt = existing.CreatedAt
	cp.UpdatedAt = time.Now().UTC()
	m.users[cp.ID] = cp
	out := cloneUser(cp)
	return &out, nil
}

func (m *MemoryStore) SetUserStatus(ctx context.Context, id int64, status string) (*User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.users[id]
	if !ok {
		return nil, ErrNotFound
	}
	u.Status, u.Enabled = normalizeUserStatus(status, status == UserStatusActive)
	if u.Status == UserStatusArchived {
		now := time.Now().UTC()
		u.ArchivedAt = &now
	} else {
		u.ArchivedAt = nil
	}
	u.UpdatedAt = time.Now().UTC()
	m.users[id] = u
	out := cloneUser(u)
	return &out, nil
}

func (m *MemoryStore) DeleteUser(ctx context.Context, id int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.users[id]; !ok {
		return ErrNotFound
	}
	delete(m.users, id)
	return nil
}

func (m *MemoryStore) GetUserByID(ctx context.Context, id int64) (*User, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	u, ok := m.users[id]
	if !ok {
		return nil, ErrNotFound
	}
	out := cloneUser(u)
	return &out, nil
}

func (m *MemoryStore) GetUserByUsername(ctx context.Context, username string) (*User, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	target := strings.ToLower(strings.TrimSpace(username))
	for _, u := range m.users {
		if strings.ToLower(strings.TrimSpace(u.Username)) == target {
			out := cloneUser(u)
			return &out, nil
		}
	}
	return nil, ErrNotFound
}

func (m *MemoryStore) ListUsers(ctx context.Context, search, statusFilter string) ([]User, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	q := strings.ToLower(strings.TrimSpace(search))
	sf := strings.ToLower(strings.TrimSpace(statusFilter))
	var list []User
	for _, u := range m.users {
		switch sf {
		case "", "non_archived":
			if u.Status == UserStatusArchived {
				continue
			}
		case "all":
		case UserStatusActive, UserStatusDisabled, UserStatusArchived:
			if u.Status != sf {
				continue
			}
		}
		if q != "" &&
			!strings.Contains(strings.ToLower(u.Username), q) &&
			!strings.Contains(strings.ToLower(u.FullName), q) &&
			!strings.Contains(strings.ToLower(u.Email), q) &&
			!strings.Contains(strings.ToLower(u.FramedIP), q) {
			continue
		}
		list = append(list, cloneUser(u))
	}
	sort.Slice(list, func(i, j int) bool { return list[i].ID > list[j].ID })
	return list, nil
}

func (m *MemoryStore) CreateNASClient(ctx context.Context, nas *NASClient) (*NASClient, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, existing := range m.nas {
		if existing.Name == nas.Name {
			return nil, ErrDuplicate
		}
	}
	now := time.Now().UTC()
	cp := *nas
	cp.ID = m.allocID()
	if cp.CoAPort <= 0 {
		cp.CoAPort = 3799
	}
	cp.CreatedAt = now
	cp.UpdatedAt = now
	m.nas[cp.ID] = cp
	return &cp, nil
}

func (m *MemoryStore) UpdateNASClient(ctx context.Context, nas *NASClient) (*NASClient, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	existing, ok := m.nas[nas.ID]
	if !ok {
		return nil, ErrNotFound
	}
	cp := *nas
	if cp.Secret == "" {
		cp.Secret = existing.Secret
	}
	if cp.CoAPort <= 0 {
		cp.CoAPort = 3799
	}
	cp.CreatedAt = existing.CreatedAt
	cp.UpdatedAt = time.Now().UTC()
	m.nas[cp.ID] = cp
	return &cp, nil
}

func (m *MemoryStore) DeleteNASClient(ctx context.Context, id int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.nas[id]; !ok {
		return ErrNotFound
	}
	delete(m.nas, id)
	return nil
}

func (m *MemoryStore) GetNASClientByID(ctx context.Context, id int64) (*NASClient, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	n, ok := m.nas[id]
	if !ok {
		return nil, ErrNotFound
	}
	return &n, nil
}

func (m *MemoryStore) FindNASClientByIP(ctx context.Context, ip string) (*NASClient, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var cidrMatch *NASClient
	for _, n := range m.nas {
		if !n.Enabled {
			continue
		}
		if strings.TrimSpace(n.IPAddress) == strings.TrimSpace(ip) {
			cp := n
			return &cp, nil
		}
		if cidrMatch == nil && matchIPOrCIDR(n.IPAddress, ip) {
			cp := n
			cidrMatch = &cp
		}
	}
	if cidrMatch != nil {
		return cidrMatch, nil
	}
	return nil, ErrNotFound
}

func (m *MemoryStore) ListNASClients(ctx context.Context) ([]NASClient, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var list []NASClient
	for _, n := range m.nas {
		list = append(list, n)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].ID < list[j].ID })
	return list, nil
}

func (m *MemoryStore) UpsertAuthSession(ctx context.Context, sess *Session) (*Session, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now().UTC()
	m.cleanupAbandonedLocked(now, DefaultConnectingSessionTTL)
	if strings.TrimSpace(sess.ClientID) == "" {
		cp := *sess
		return &cp, nil
	}
	var bestKey string
	var best *Session
	for k, existing := range m.sessions {
		if existing.ClientID != sess.ClientID {
			continue
		}
		if existing.Status == SessionStatusActive {
			if best == nil || best.Status != SessionStatusActive || existing.StartTime.After(best.StartTime) {
				cp := existing
				best = &cp
				bestKey = k
			}
		} else if IsPreConnectStatus(existing.Status) && now.Sub(existing.LastUpdateTime) <= DefaultConnectingSessionTTL {
			if best == nil || (best.Status != SessionStatusActive && existing.StartTime.After(best.StartTime)) {
				cp := existing
				best = &cp
				bestKey = k
			}
		}
	}
	if best != nil {
		if best.Status == SessionStatusActive {
			if strings.EqualFold(best.Username, sess.Username) {
				existing := m.sessions[bestKey]
				existing.Username = sess.Username
				if sess.ClassHex != "" {
					existing.ClassHex = sess.ClassHex
				}
				if sess.FramedIP != "" {
					existing.FramedIP = sess.FramedIP
				}
				if sess.SessionTimeout > 0 {
					existing.SessionTimeout = sess.SessionTimeout
				}
				existing.LastUpdateTime = now
				m.sessions[bestKey] = existing
				cp := existing
				return &cp, nil
			}
		} else {
			existing := m.sessions[bestKey]
			existing.Status = SessionStatusConnecting
			existing.Username = sess.Username
			if sess.AuthSource != "" {
				existing.AuthSource = sess.AuthSource
			}
			if sess.ClassHex != "" {
				existing.ClassHex = sess.ClassHex
			}
			if sess.FramedIP != "" {
				existing.FramedIP = sess.FramedIP
			}
			if sess.SessionTimeout > 0 {
				existing.SessionTimeout = sess.SessionTimeout
			}
			existing.LastUpdateTime = now
			m.sessions[bestKey] = existing
			cp := existing
			return &cp, nil
		}
	}
	cp := *sess
	if existing, ok := m.sessions[sess.AcctSessionID]; ok {
		existing.Username = sess.Username
		if sess.ClassHex != "" {
			existing.ClassHex = sess.ClassHex
		}
		if sess.FramedIP != "" {
			existing.FramedIP = sess.FramedIP
		}
		existing.LastUpdateTime = now
		m.sessions[sess.AcctSessionID] = existing
		out := existing
		return &out, nil
	}
	cp.ID = m.allocID()
	if cp.Status == "" || cp.Status == SessionStatusAuthenticating {
		cp.Status = SessionStatusConnecting
	}
	cp.StartTime = now
	cp.LastUpdateTime = now
	m.sessions[cp.AcctSessionID] = cp
	return &cp, nil
}

func (m *MemoryStore) StartSession(ctx context.Context, sess *Session) (*Session, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now().UTC()
	if existing, ok := m.sessions[sess.AcctSessionID]; ok {
		if sess.ClientID != "" {
			existing.ClientID = sess.ClientID
		}
		if sess.OpenVPNCID != "" {
			existing.OpenVPNCID = sess.OpenVPNCID
		}
		existing.Username = sess.Username
		if sess.NASIP != "" {
			existing.NASIP = sess.NASIP
		}
		if sess.NASIdentifier != "" {
			existing.NASIdentifier = sess.NASIdentifier
		}
		if sess.FramedIP != "" {
			existing.FramedIP = sess.FramedIP
		}
		if sess.CallingStationID != "" {
			existing.CallingStationID = sess.CallingStationID
		}
		if sess.ClassHex != "" {
			existing.ClassHex = sess.ClassHex
		}
		if sess.SessionTimeout > 0 {
			existing.SessionTimeout = sess.SessionTimeout
		}
		if existing.Status != SessionStatusActive {
			existing.StartTime = now
		}
		existing.AcctStartPending = sess.AcctStartPending
		existing.Status = SessionStatusActive
		existing.LastUpdateTime = now
		m.sessions[sess.AcctSessionID] = existing
		cp := existing
		return &cp, nil
	}
	cp := *sess
	cp.ID = m.allocID()
	cp.Status = SessionStatusActive
	cp.StartTime = now
	cp.LastUpdateTime = now
	m.sessions[cp.AcctSessionID] = cp
	return &cp, nil
}

// SetSessionStartTime overrides StartTime for a session in tests (used to simulate elapsed Session-Timeout without sleeping).
func (m *MemoryStore) SetSessionStartTime(acctSessionID string, start time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if sess, ok := m.sessions[acctSessionID]; ok {
		sess.StartTime = start.UTC()
		m.sessions[acctSessionID] = sess
	}
}

func (m *MemoryStore) UpdateSessionOpenVPNCID(ctx context.Context, acctSessionID, cid string) error {
	cid = strings.TrimSpace(cid)
	if acctSessionID == "" || cid == "" {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	sess, ok := m.sessions[acctSessionID]
	if !ok || sess.Status != SessionStatusActive {
		return nil
	}
	sess.OpenVPNCID = cid
	sess.LastUpdateTime = time.Now().UTC()
	m.sessions[acctSessionID] = sess
	return nil
}

func (m *MemoryStore) MarkSessionAcctStarted(ctx context.Context, acctSessionID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	sess, ok := m.sessions[acctSessionID]
	if !ok {
		return ErrNotFound
	}
	sess.AcctStartPending = false
	sess.LastUpdateTime = time.Now().UTC()
	m.sessions[acctSessionID] = sess
	return nil
}

func (m *MemoryStore) SetSessionPendingTerminateCause(ctx context.Context, acctSessionID, cause string) error {
	cause = strings.TrimSpace(cause)
	if acctSessionID == "" || cause == "" {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	sess, ok := m.sessions[acctSessionID]
	if !ok || sess.Status != SessionStatusActive {
		return nil
	}
	sess.PendingTerminateCause = cause
	sess.LastUpdateTime = time.Now().UTC()
	m.sessions[acctSessionID] = sess
	return nil
}

func (m *MemoryStore) TransitionActiveSessionToStopped(ctx context.Context, acctSessionID string, sessionTime, inputOctets, outputOctets int64, fallbackCause string) (bool, *Session, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	sess, ok := m.sessions[acctSessionID]
	if !ok {
		return false, nil, ErrNotFound
	}
	if sess.Status != SessionStatusActive {
		cp := sess
		return false, &cp, nil
	}
	now := time.Now().UTC()
	sess.Status = SessionStatusStopped
	sess.StopTime = &now
	sess.LastUpdateTime = now
	if sessionTime > sess.SessionTime {
		sess.SessionTime = sessionTime
	}
	if inputOctets > sess.InputOctets {
		sess.InputOctets = inputOctets
	}
	if outputOctets > sess.OutputOctets {
		sess.OutputOctets = outputOctets
	}
	fc := strings.TrimSpace(fallbackCause)
	switch {
	case (fc == "" || fc == "User-Request") && sess.PendingTerminateCause != "":
		sess.TerminateCause = sess.PendingTerminateCause
	case fc != "":
		sess.TerminateCause = fc
	case sess.PendingTerminateCause != "":
		sess.TerminateCause = sess.PendingTerminateCause
	}
	m.sessions[acctSessionID] = sess
	cp := sess
	return true, &cp, nil
}

func (m *MemoryStore) UpdateSessionInterim(ctx context.Context, acctSessionID string, framedIP string, sessionTime, inputOctets, outputOctets int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	sess, ok := m.sessions[acctSessionID]
	if !ok {
		return ErrNotFound
	}
	if sess.Status == SessionStatusStopped {
		return nil
	}
	if framedIP != "" {
		sess.FramedIP = framedIP
	}
	if sessionTime > sess.SessionTime {
		sess.SessionTime = sessionTime
	}
	if inputOctets > sess.InputOctets {
		sess.InputOctets = inputOctets
	}
	if outputOctets > sess.OutputOctets {
		sess.OutputOctets = outputOctets
	}
	sess.Status = SessionStatusActive
	sess.LastUpdateTime = time.Now().UTC()
	m.sessions[acctSessionID] = sess
	return nil
}

func (m *MemoryStore) StopSession(ctx context.Context, acctSessionID string, sessionTime, inputOctets, outputOctets int64, terminateCause string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	sess, ok := m.sessions[acctSessionID]
	if !ok {
		return ErrNotFound
	}
	now := time.Now().UTC()
	sess.Status = SessionStatusStopped
	sess.StopTime = &now
	sess.LastUpdateTime = now
	if sessionTime > sess.SessionTime {
		sess.SessionTime = sessionTime
	}
	if inputOctets > sess.InputOctets {
		sess.InputOctets = inputOctets
	}
	if outputOctets > sess.OutputOctets {
		sess.OutputOctets = outputOctets
	}
	if terminateCause != "" {
		sess.TerminateCause = terminateCause
	}
	m.sessions[acctSessionID] = sess
	return nil
}

func (m *MemoryStore) GetSessionByAcctID(ctx context.Context, acctSessionID string) (*Session, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	sess, ok := m.sessions[acctSessionID]
	if !ok {
		return nil, ErrNotFound
	}
	cp := sess
	return &cp, nil
}

func (m *MemoryStore) GetActiveSessionByClientID(ctx context.Context, clientID string) (*Session, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	clientID = strings.TrimSpace(clientID)
	if clientID == "" {
		return nil, ErrNotFound
	}
	now := time.Now().UTC()
	var best *Session
	for _, s := range m.sessions {
		if s.ClientID != clientID {
			continue
		}
		isValidPre := IsPreConnectStatus(s.Status) && now.Sub(s.LastUpdateTime) <= DefaultConnectingSessionTTL
		if s.Status != SessionStatusActive && !isValidPre {
			continue
		}
		if best == nil {
			cp := s
			best = &cp
			continue
		}
		if s.Status == SessionStatusActive && best.Status != SessionStatusActive {
			cp := s
			best = &cp
		} else if s.Status == best.Status && s.StartTime.After(best.StartTime) {
			cp := s
			best = &cp
		}
	}
	if best == nil {
		return nil, ErrNotFound
	}
	return best, nil
}

func (m *MemoryStore) GetLiveSessionByClientID(ctx context.Context, clientID string) (*Session, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	clientID = strings.TrimSpace(clientID)
	if clientID == "" {
		return nil, ErrNotFound
	}
	var best *Session
	for _, s := range m.sessions {
		if s.ClientID != clientID || s.Status != SessionStatusActive {
			continue
		}
		if best == nil || s.StartTime.After(best.StartTime) {
			cp := s
			best = &cp
		}
	}
	if best == nil {
		return nil, ErrNotFound
	}
	return best, nil
}

func (m *MemoryStore) FindActiveSessions(ctx context.Context, acctSessionID, username, framedIP string) ([]Session, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var list []Session
	for _, s := range m.sessions {
		if s.Status != SessionStatusActive {
			continue
		}
		if acctSessionID != "" && s.AcctSessionID != acctSessionID {
			continue
		}
		if username != "" && s.Username != username {
			continue
		}
		if framedIP != "" && s.FramedIP != framedIP {
			continue
		}
		list = append(list, s)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].StartTime.After(list[j].StartTime) })
	return list, nil
}

func (m *MemoryStore) CountActiveSessionsByUser(ctx context.Context, username string) (int, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	cnt := 0
	for _, s := range m.sessions {
		if s.Username == username && s.Status == SessionStatusActive {
			cnt++
		}
	}
	return cnt, nil
}

func (m *MemoryStore) ListSessions(ctx context.Context, filter SessionFilter) ([]Session, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var list []Session
	for _, s := range m.sessions {
		if filter.Status != "" {
			if IsPreConnectStatus(filter.Status) {
				if !IsPreConnectStatus(s.Status) {
					continue
				}
			} else if s.Status != filter.Status {
				continue
			}
		}
		if filter.Username != "" && !strings.Contains(strings.ToLower(s.Username), strings.ToLower(filter.Username)) {
			continue
		}
		if filter.AcctSessionID != "" && s.AcctSessionID != filter.AcctSessionID {
			continue
		}
		if filter.FramedIP != "" && s.FramedIP != filter.FramedIP {
			continue
		}
		if filter.ClientID != "" && s.ClientID != filter.ClientID {
			continue
		}
		if filter.NASIP != "" && s.NASIP != filter.NASIP {
			continue
		}
		list = append(list, s)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].StartTime.After(list[j].StartTime) })
	if filter.Limit > 0 && len(list) > filter.Limit {
		list = list[:filter.Limit]
	}
	return list, nil
}

func (m *MemoryStore) DeleteSessionByAcctID(ctx context.Context, acctSessionID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.sessions, acctSessionID)
	return nil
}

func (m *MemoryStore) DeleteSessionByClientID(ctx context.Context, clientID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for k, s := range m.sessions {
		if s.ClientID == clientID {
			delete(m.sessions, k)
		}
	}
	return nil
}

func (m *MemoryStore) cleanupAbandonedLocked(now time.Time, maxAge time.Duration) int64 {
	if maxAge <= 0 {
		maxAge = DefaultConnectingSessionTTL
	}
	for k, existing := range m.challenges {
		if now.After(existing.ExpiresAt) {
			delete(m.challenges, k)
		}
	}
	var removed int64
	for k, s := range m.sessions {
		if IsPreConnectStatus(s.Status) && (strings.TrimSpace(s.ClientID) == "" || now.Sub(s.LastUpdateTime) > maxAge) {
			delete(m.sessions, k)
			removed++
		}
	}
	return removed
}

func (m *MemoryStore) CleanupAbandonedSessions(ctx context.Context, maxAge time.Duration) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.cleanupAbandonedLocked(time.Now().UTC(), maxAge), nil
}

func (m *MemoryStore) CreateAuthChallenge(ctx context.Context, ch *AuthChallenge) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now().UTC()
	for k, existing := range m.challenges {
		if now.After(existing.ExpiresAt) {
			delete(m.challenges, k)
		}
	}
	cp := *ch
	cp.RadiusState = append([]byte(nil), ch.RadiusState...)
	cp.CreatedAt = now
	m.challenges[cp.StateID] = cp
	return nil
}

func (m *MemoryStore) ConsumeAuthChallenge(ctx context.Context, stateID, username string) (*AuthChallenge, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	ch, ok := m.challenges[stateID]
	if !ok {
		return nil, ErrNotFound
	}
	delete(m.challenges, stateID)
	if ch.Username != username || time.Now().UTC().After(ch.ExpiresAt) {
		return nil, ErrNotFound
	}
	cp := ch
	cp.RadiusState = append([]byte(nil), ch.RadiusState...)
	return &cp, nil
}

func (m *MemoryStore) InsertAuthLog(ctx context.Context, l *AuthLog) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	l.ID = m.allocID()
	l.CreatedAt = time.Now().UTC()
	m.authLogs = append(m.authLogs, *l)
	return nil
}

func (m *MemoryStore) ListAuthLogs(ctx context.Context, username string, limit int) ([]AuthLog, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if limit <= 0 {
		limit = 100
	}
	var out []AuthLog
	for i := len(m.authLogs) - 1; i >= 0; i-- {
		l := m.authLogs[i]
		if username != "" && !strings.Contains(strings.ToLower(l.Username), strings.ToLower(username)) {
			continue
		}
		out = append(out, l)
		if len(out) >= limit {
			break
		}
	}
	return out, nil
}

func (m *MemoryStore) SaveCA(ctx context.Context, ca *PKICA) (*PKICA, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := *ca
	cp.ID = m.allocID()
	cp.CreatedAt = time.Now().UTC()
	m.cas = append(m.cas, cp)
	return &cp, nil
}

func (m *MemoryStore) GetActiveCA(ctx context.Context) (*PKICA, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if len(m.cas) == 0 {
		return nil, ErrNotFound
	}
	cp := m.cas[len(m.cas)-1]
	return &cp, nil
}

func (m *MemoryStore) CreateCertificate(ctx context.Context, cert *Certificate) (*Certificate, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, existing := range m.certs {
		if existing.Serial == cert.Serial {
			return nil, ErrDuplicate
		}
	}
	cp := *cert
	cp.ID = m.allocID()
	if cp.Status == "" {
		cp.Status = CertStatusActive
	}
	cp.CreatedAt = time.Now().UTC()
	m.certs[cp.ID] = cp
	return &cp, nil
}

func (m *MemoryStore) GetCertificateByID(ctx context.Context, id int64) (*Certificate, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	c, ok := m.certs[id]
	if !ok {
		return nil, ErrNotFound
	}
	return &c, nil
}

func (m *MemoryStore) ListCertificates(ctx context.Context, certType, username string) ([]Certificate, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	q := strings.ToLower(strings.TrimSpace(username))
	var list []Certificate
	for _, c := range m.certs {
		if certType != "" && c.CertType != certType {
			continue
		}
		if q != "" && !strings.Contains(strings.ToLower(c.Username), q) && !strings.Contains(strings.ToLower(c.CommonName), q) {
			continue
		}
		list = append(list, c)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].ID > list[j].ID })
	return list, nil
}

func (m *MemoryStore) RevokeCertificate(ctx context.Context, id int64, reason string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.certs[id]
	if !ok {
		return ErrNotFound
	}
	now := time.Now().UTC()
	c.Status = CertStatusRevoked
	c.RevokedAt = &now
	c.RevokeReason = reason
	m.certs[id] = c
	return nil
}

func (m *MemoryStore) ListRevokedCertificates(ctx context.Context) ([]Certificate, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var list []Certificate
	for _, c := range m.certs {
		if c.Status == CertStatusRevoked {
			list = append(list, c)
		}
	}
	return list, nil
}

func (m *MemoryStore) GetSetting(ctx context.Context, key string) (string, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	v, ok := m.settings[key]
	if !ok {
		return "", ErrNotFound
	}
	return v, nil
}

func (m *MemoryStore) SetSetting(ctx context.Context, key, value string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.settings[key] = value
	return nil
}

func (m *MemoryStore) GetDashboardStats(ctx context.Context) (*DashboardStats, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var st DashboardStats
	for _, u := range m.users {
		switch u.Status {
		case UserStatusArchived:
			st.ArchivedUsers++
		case UserStatusDisabled:
			st.TotalUsers++
			st.DisabledUsers++
			if u.AuthSource == AuthSourceLDAP {
				st.LDAPUsers++
			}
		default:
			st.TotalUsers++
			st.EnabledUsers++
			if u.AuthSource == AuthSourceLDAP {
				st.LDAPUsers++
			}
		}
	}
	for _, s := range m.sessions {
		if s.Status == SessionStatusActive {
			st.ActiveSessions++
		}
		st.TotalInputOctets += s.InputOctets
		st.TotalOutputOctets += s.OutputOctets
	}
	for _, c := range m.certs {
		if c.Status == CertStatusActive {
			st.ActiveCerts++
			alg := strings.ToUpper(c.Algorithm)
			if strings.HasPrefix(alg, "ML-DSA") || strings.HasPrefix(alg, "SLH-DSA") {
				st.PQCCerts++
			}
		}
	}
	cutoff := time.Now().Add(-24 * time.Hour)
	for _, l := range m.authLogs {
		if l.CreatedAt.After(cutoff) {
			if l.Reply == "Access-Accept" {
				st.AuthAccept24h++
			} else if l.Reply == "Access-Reject" {
				st.AuthReject24h++
			}
		}
	}
	return &st, nil
}
