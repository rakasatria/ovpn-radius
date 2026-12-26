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
	mu       sync.RWMutex
	nextID   int64
	admins   map[string]AdminUser
	users    map[int64]User
	nas        map[int64]NASClient
	sessions   map[string]Session // keyed by acct_session_id
	challenges map[string]AuthChallenge
	authLogs   []AuthLog
	cas      []PKICA
	certs    map[int64]Certificate
	settings map[string]string
}

func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		nextID:   1,
		admins:   make(map[string]AdminUser),
		users:    make(map[int64]User),
		nas:        make(map[int64]NASClient),
		sessions:   make(map[string]Session),
		challenges: make(map[string]AuthChallenge),
		certs:      make(map[int64]Certificate),
		settings: make(map[string]string),
	}
}

func (m *MemoryStore) allocID() int64 {
	id := m.nextID
	m.nextID++
	return id
}

func (m *MemoryStore) Close() error                    { return nil }
func (m *MemoryStore) Migrate(ctx context.Context) error { return nil }

func (m *MemoryStore) HasAdminUser(ctx context.Context) (bool, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.admins) > 0, nil
}

func (m *MemoryStore) GetAdminByUsername(ctx context.Context, username string) (*AdminUser, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	a, ok := m.admins[username]
	if !ok {
		return nil, ErrNotFound
	}
	return &a, nil
}

func (m *MemoryStore) EnsureAdminUser(ctx context.Context, username, passwordHash string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.admins[username]; exists {
		return nil
	}
	now := time.Now().UTC()
	m.admins[username] = AdminUser{
		ID:           m.allocID(),
		Username:     username,
		PasswordHash: passwordHash,
		Role:         "admin",
		CreatedAt:    now,
		UpdatedAt:    now,
	}
	return nil
}

func (m *MemoryStore) UpsertAdminUser(ctx context.Context, username, passwordHash string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now().UTC()
	if existing, ok := m.admins[username]; ok {
		existing.PasswordHash = passwordHash
		existing.UpdatedAt = now
		m.admins[username] = existing
		return nil
	}
	m.admins[username] = AdminUser{
		ID:           m.allocID(),
		Username:     username,
		PasswordHash: passwordHash,
		Role:         "admin",
		CreatedAt:    now,
		UpdatedAt:    now,
	}
	return nil
}

func (m *MemoryStore) UpdateAdminPassword(ctx context.Context, username, passwordHash string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	a, ok := m.admins[username]
	if !ok {
		return ErrNotFound
	}
	a.PasswordHash = passwordHash
	a.UpdatedAt = time.Now().UTC()
	m.admins[username] = a
	return nil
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
	if sess.ClientID != "" {
		for k, existing := range m.sessions {
			if existing.ClientID == sess.ClientID && (existing.Status == SessionStatusAuthenticating || existing.Status == SessionStatusActive) {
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
				m.sessions[k] = existing
				cp := existing
				return &cp, nil
			}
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
	if cp.Status == "" {
		cp.Status = SessionStatusAuthenticating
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
	var best *Session
	for _, s := range m.sessions {
		if s.ClientID == clientID && (s.Status == SessionStatusAuthenticating || s.Status == SessionStatusActive) {
			if best == nil || s.StartTime.After(best.StartTime) {
				cp := s
				best = &cp
			}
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
		if s.Status != SessionStatusActive && s.Status != SessionStatusAuthenticating {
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
		if filter.Status != "" && s.Status != filter.Status {
			continue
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
