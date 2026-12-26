package ldapauth

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"

	"gss.co.id/ovpn-radius/internal/config"
)

var reLDAPAttr = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9;-]{0,63}$`)

// AuthResult holds canonicalized user metadata returned after successful LDAP / AD / OpenLDAP authentication.
type AuthResult struct {
	Username string   `json:"username"`
	DN       string   `json:"dn"`
	FullName string   `json:"full_name"`
	Email    string   `json:"email"`
	Groups   []string `json:"groups,omitempty"`
}

// DirectoryUser represents a user entry returned from an LDAP / AD / OpenLDAP search.
type DirectoryUser struct {
	Username string `json:"username"`
	DN       string `json:"dn"`
	FullName string `json:"full_name"`
	Email    string `json:"email"`
}

// Client is an LDAP / Active Directory / OpenLDAP client with LDAPS/StartTLS + PQC hybrid TLS 1.3 support.
type Client struct {
	cfg config.LDAPConfig
}

func NewClient(cfg config.LDAPConfig) *Client {
	return &Client{cfg: cfg}
}

// BuildTLSConfig configures TLS 1.2+ with Go's native PQC hybrid X25519MLKEM768 key exchange preferred for LDAPS/StartTLS.
func BuildTLSConfig(serverName string, insecureSkipVerify bool) *tls.Config {
	return &tls.Config{
		ServerName:         serverName,
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: insecureSkipVerify,
		CurvePreferences: []tls.CurveID{
			tls.X25519MLKEM768,
			tls.X25519,
			tls.CurveP256,
			tls.CurveP384,
		},
	}
}

func (c *Client) effectiveUserFilter() string {
	if strings.TrimSpace(c.cfg.UserFilter) != "" {
		return c.cfg.UserFilter
	}
	if strings.EqualFold(c.cfg.DirectoryType, "ad") {
		return "(&(objectClass=user)(!(objectClass=computer))(sAMAccountName=%s))"
	}
	return "(&(objectClass=inetOrgPerson)(uid=%s))"
}

func safeAttr(val, fallback string) string {
	v := strings.TrimSpace(val)
	if reLDAPAttr.MatchString(v) {
		return v
	}
	return fallback
}

func (c *Client) effectiveAttrs() (userAttr, fullNameAttr, emailAttr string) {
	isAD := strings.EqualFold(c.cfg.DirectoryType, "ad")
	if isAD {
		userAttr = safeAttr(c.cfg.AttrUsername, "sAMAccountName")
		fullNameAttr = safeAttr(c.cfg.AttrFullName, "displayName")
	} else {
		userAttr = safeAttr(c.cfg.AttrUsername, "uid")
		fullNameAttr = safeAttr(c.cfg.AttrFullName, "cn")
	}
	emailAttr = safeAttr(c.cfg.AttrEmail, "mail")
	return
}

// BuildUserFilter safely escapes username against LDAP filter injection (RFC 4515) using ReplaceAll (supports multi-%s filters).
func BuildUserFilter(template, username string) string {
	escaped := ldap.EscapeFilter(username)
	if strings.Contains(template, "%s") {
		return strings.ReplaceAll(template, "%s", escaped)
	}
	attr := safeAttr(template, "uid")
	return fmt.Sprintf("(%s=%s)", attr, escaped)
}

// BuildDirectBindIdentity builds a validated user DN or AD UPN for direct-bind mode (when BindDN is empty).
// Rejects cross-domain/DN injection characters (@ with mismatched domain, \, ,, =).
func BuildDirectBindIdentity(cfg config.LDAPConfig, username string) (string, error) {
	u := strings.TrimSpace(username)
	if u == "" {
		return "", errors.New("username is required")
	}
	if strings.ContainsAny(u, "\\,=\r\n\x00") {
		return "", errors.New("username contains forbidden LDAP characters")
	}
	if strings.TrimSpace(cfg.UserDNTemplate) != "" {
		return strings.ReplaceAll(cfg.UserDNTemplate, "%s", ldap.EscapeDN(u)), nil
	}
	if strings.EqualFold(cfg.DirectoryType, "ad") && strings.TrimSpace(cfg.Domain) != "" {
		dom := strings.TrimSpace(cfg.Domain)
		if strings.Contains(u, "@") {
			parts := strings.Split(u, "@")
			if len(parts) != 2 || !strings.EqualFold(parts[1], dom) {
				return "", errors.New("username domain does not match configured Active Directory domain")
			}
			return u, nil
		}
		return u + "@" + dom, nil
	}
	if strings.Contains(u, "@") {
		return "", errors.New("unexpected domain qualifier in username")
	}
	if cfg.BaseDN != "" {
		return fmt.Sprintf("uid=%s,%s", ldap.EscapeDN(u), cfg.BaseDN), nil
	}
	return u, nil
}

func (c *Client) dial(ctx context.Context) (*ldap.Conn, error) {
	rawURL := strings.TrimSpace(c.cfg.URL)
	if rawURL == "" {
		return nil, errors.New("LDAP URL is not configured")
	}
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("invalid LDAP URL: %w", err)
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "ldap" && scheme != "ldaps" {
		return nil, fmt.Errorf("unsupported LDAP URL scheme %q (must be ldap or ldaps)", parsed.Scheme)
	}

	timeout := time.Duration(c.cfg.TimeoutSeconds) * time.Second
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	dialer := &net.Dialer{Timeout: timeout}
	if deadline, ok := ctx.Deadline(); ok {
		dialer.Deadline = deadline
	}

	// Explicitly populate ServerName so StartTLS verifies hostname certificate properly!
	tlsCfg := BuildTLSConfig(parsed.Hostname(), c.cfg.InsecureSkipVerify)
	conn, err := ldap.DialURL(rawURL, ldap.DialWithDialer(dialer), ldap.DialWithTLSConfig(tlsCfg))
	if err != nil {
		return nil, fmt.Errorf("ldap dial failed: %w", err)
	}
	conn.SetTimeout(timeout)

	if c.cfg.StartTLS && scheme != "ldaps" {
		if err := conn.StartTLS(tlsCfg); err != nil {
			conn.Close()
			return nil, fmt.Errorf("ldap starttls failed: %w", err)
		}
	}
	return conn, nil
}

// TestConnection verifies connectivity and service account bind (if configured) to OpenLDAP / Active Directory.
func (c *Client) TestConnection(ctx context.Context) error {
	conn, err := c.dial(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()

	if strings.TrimSpace(c.cfg.BindDN) != "" {
		if err := conn.Bind(c.cfg.BindDN, c.cfg.BindPassword); err != nil {
			return fmt.Errorf("service bind failed: %w", err)
		}
	}
	if strings.TrimSpace(c.cfg.BaseDN) != "" {
		sr := ldap.NewSearchRequest(
			c.cfg.BaseDN,
			ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, c.cfg.TimeoutSeconds, false,
			"(objectClass=*)", []string{"dn"}, nil,
		)
		if _, err := conn.Search(sr); err != nil {
			return fmt.Errorf("base DN search failed: %w", err)
		}
	}
	return nil
}

// Authenticate verifies username & password against OpenLDAP, Active Directory, or generic LDAP.
// Always authenticates user credentials BEFORE exposing account disabled/group errors (eliminating pre-auth oracle),
// and canonicalizes AuthResult.Username from the directory attribute.
func (c *Client) Authenticate(ctx context.Context, username, password string) (*AuthResult, error) {
	if !c.cfg.Enabled {
		return nil, errors.New("LDAP authentication is disabled")
	}
	if strings.TrimSpace(username) == "" || password == "" {
		return nil, errors.New("username and password are required")
	}

	conn, err := c.dial(ctx)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	userAttr, fullNameAttr, emailAttr := c.effectiveAttrs()
	result := &AuthResult{Username: strings.ToLower(strings.TrimSpace(username))}

	// Mode 1: Direct Bind (when BindDN is not set)
	if strings.TrimSpace(c.cfg.BindDN) == "" {
		bindID, err := BuildDirectBindIdentity(c.cfg, username)
		if err != nil {
			return nil, err
		}
		if err := conn.Bind(bindID, password); err != nil {
			return nil, errors.New("invalid directory credentials")
		}
		result.DN = bindID
		if strings.TrimSpace(c.cfg.BaseDN) != "" {
			entry, err := c.findUserEntry(conn, username, userAttr, fullNameAttr, emailAttr)
			if err != nil {
				return nil, err
			}
			result.DN = entry.DN
			result.Username = strings.ToLower(strings.TrimSpace(firstNonEmpty(entry.GetAttributeValue(userAttr), username)))
			result.FullName = firstNonEmpty(entry.GetAttributeValue(fullNameAttr), entry.GetAttributeValue("cn"))
			result.Email = entry.GetAttributeValue(emailAttr)
			result.Groups = entry.GetAttributeValues("memberOf")
			if err := c.checkADAccountEnabled(entry); err != nil {
				return nil, err
			}
		}
		if err := c.verifyGroupMembership(conn, result.DN, result.Username, result.Groups); err != nil {
			return nil, err
		}
		return result, nil
	}

	// Mode 2: Service Account Search -> User Bind -> Policy / Group Verification
	if err := conn.Bind(c.cfg.BindDN, c.cfg.BindPassword); err != nil {
		return nil, fmt.Errorf("ldap service bind failed: %w", err)
	}

	entry, err := c.findUserEntry(conn, username, userAttr, fullNameAttr, emailAttr)
	if err != nil {
		return nil, errors.New("invalid directory credentials")
	}
	if strings.TrimSpace(entry.DN) == "" {
		return nil, errors.New("directory entry missing DN")
	}

	// Bind as the user FIRST before checking disabled/group policy to prevent pre-auth enumeration!
	if err := conn.Bind(entry.DN, password); err != nil {
		return nil, errors.New("invalid directory credentials")
	}

	result.DN = entry.DN
	result.Username = strings.ToLower(strings.TrimSpace(firstNonEmpty(entry.GetAttributeValue(userAttr), username)))
	result.FullName = firstNonEmpty(entry.GetAttributeValue(fullNameAttr), entry.GetAttributeValue("cn"))
	result.Email = entry.GetAttributeValue(emailAttr)
	result.Groups = entry.GetAttributeValues("memberOf")

	if err := c.checkADAccountEnabled(entry); err != nil {
		return nil, err
	}

	// Re-bind as service account if group search requires read access on group objects
	if strings.TrimSpace(c.cfg.GroupDN) != "" || strings.TrimSpace(c.cfg.GroupFilter) != "" {
		_ = conn.Bind(c.cfg.BindDN, c.cfg.BindPassword)
	}
	if err := c.verifyGroupMembership(conn, result.DN, result.Username, result.Groups); err != nil {
		return nil, err
	}

	return result, nil
}

func (c *Client) checkADAccountEnabled(entry *ldap.Entry) error {
	if !strings.EqualFold(c.cfg.DirectoryType, "ad") {
		return nil
	}
	if uac := entry.GetAttributeValue("userAccountControl"); uac != "" {
		var flags int
		if _, err := fmt.Sscanf(uac, "%d", &flags); err == nil && (flags&2) != 0 {
			return errors.New("active directory account is disabled")
		}
	}
	return nil
}

func (c *Client) findUserEntry(conn *ldap.Conn, username, userAttr, fullNameAttr, emailAttr string) (*ldap.Entry, error) {
	if strings.TrimSpace(c.cfg.BaseDN) == "" {
		return nil, errors.New("LDAP BaseDN is required for user search")
	}
	filter := BuildUserFilter(c.effectiveUserFilter(), username)
	attrs := []string{"dn", userAttr, "cn", fullNameAttr, emailAttr, "memberOf", "userAccountControl"}
	sr := ldap.NewSearchRequest(
		c.cfg.BaseDN,
		ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 2, c.cfg.TimeoutSeconds, false,
		filter, attrs, nil,
	)
	res, err := conn.Search(sr)
	if err != nil {
		return nil, fmt.Errorf("ldap user search failed: %w", err)
	}
	if len(res.Entries) == 0 {
		return nil, errors.New("user not found in directory")
	}
	if len(res.Entries) > 1 {
		return nil, fmt.Errorf("ambiguous ldap user search (%d entries matched)", len(res.Entries))
	}
	return res.Entries[0], nil
}

func (c *Client) verifyGroupMembership(conn *ldap.Conn, userDN, username string, memberOf []string) error {
	requiredGroup := strings.TrimSpace(c.cfg.GroupDN)
	groupFilter := strings.TrimSpace(c.cfg.GroupFilter)
	if requiredGroup == "" && groupFilter == "" {
		return nil
	}

	if requiredGroup != "" {
		for _, g := range memberOf {
			if strings.EqualFold(strings.TrimSpace(g), requiredGroup) {
				return nil
			}
		}
	}

	if requiredGroup != "" && c.cfg.NestedGroups && strings.EqualFold(c.cfg.DirectoryType, "ad") && userDN != "" {
		nestedFilter := fmt.Sprintf("(memberOf:1.2.840.113556.1.4.1941:=%s)", ldap.EscapeFilter(requiredGroup))
		sr := ldap.NewSearchRequest(
			userDN, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, c.cfg.TimeoutSeconds, false,
			nestedFilter, []string{"dn"}, nil,
		)
		if res, err := conn.Search(sr); err == nil && len(res.Entries) > 0 {
			return nil
		}
	}

	searchBase := requiredGroup
	scope := ldap.ScopeBaseObject
	if searchBase == "" {
		searchBase = c.cfg.BaseDN
		scope = ldap.ScopeWholeSubtree
	}
	if groupFilter != "" {
		filter := groupFilter
		if strings.Contains(filter, "%s") {
			filter = strings.ReplaceAll(filter, "%s", ldap.EscapeFilter(userDN))
		}
		sr := ldap.NewSearchRequest(searchBase, scope, ldap.NeverDerefAliases, 1, c.cfg.TimeoutSeconds, false, filter, []string{"dn"}, nil)
		res, err := conn.Search(sr)
		if err == nil && len(res.Entries) > 0 {
			return nil
		}
		return errors.New("user is not a member of the required LDAP group")
	}

	defaultGrpFilter := fmt.Sprintf("(|(member=%s)(uniqueMember=%s)(memberUid=%s))",
		ldap.EscapeFilter(userDN), ldap.EscapeFilter(userDN), ldap.EscapeFilter(username))
	sr := ldap.NewSearchRequest(searchBase, scope, ldap.NeverDerefAliases, 1, c.cfg.TimeoutSeconds, false, defaultGrpFilter, []string{"dn"}, nil)
	res, err := conn.Search(sr)
	if err == nil && len(res.Entries) > 0 {
		return nil
	}
	return errors.New("user is not authorized (not in required LDAP/AD group)")
}

// SearchUsers searches OpenLDAP / Active Directory users for browsing/importing from the Web Portal.
func (c *Client) SearchUsers(ctx context.Context, query string, limit int) ([]DirectoryUser, error) {
	if !c.cfg.Enabled {
		return nil, errors.New("LDAP client is disabled")
	}
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	conn, err := c.dial(ctx)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	if strings.TrimSpace(c.cfg.BindDN) != "" {
		if err := conn.Bind(c.cfg.BindDN, c.cfg.BindPassword); err != nil {
			return nil, fmt.Errorf("ldap bind failed: %w", err)
		}
	}

	userAttr, fullNameAttr, emailAttr := c.effectiveAttrs()
	q := strings.TrimSpace(query)
	objFilter := "(objectClass=inetOrgPerson)"
	if strings.EqualFold(c.cfg.DirectoryType, "ad") {
		objFilter = "(&(objectClass=user)(!(objectClass=computer)))"
	}

	var filter string
	if q == "" {
		filter = fmt.Sprintf("(&%s(%s=*))", objFilter, userAttr)
	} else {
		esc := ldap.EscapeFilter(q)
		filter = fmt.Sprintf("(&%s(%s=*)(|(%s=*%s*)(%s=*%s*)(%s=*%s*)))",
			objFilter, userAttr, userAttr, esc, fullNameAttr, esc, emailAttr, esc)
	}

	sr := ldap.NewSearchRequest(
		c.cfg.BaseDN,
		ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, limit, c.cfg.TimeoutSeconds, false,
		filter, []string{"dn", userAttr, "cn", fullNameAttr, emailAttr}, nil,
	)
	res, err := conn.Search(sr)
	if err != nil {
		return nil, fmt.Errorf("ldap search users failed: %w", err)
	}

	var users []DirectoryUser
	for _, e := range res.Entries {
		uname := e.GetAttributeValue(userAttr)
		if uname == "" {
			continue
		}
		users = append(users, DirectoryUser{
			Username: strings.ToLower(strings.TrimSpace(uname)),
			DN:       e.DN,
			FullName: firstNonEmpty(e.GetAttributeValue(fullNameAttr), e.GetAttributeValue("cn")),
			Email:    e.GetAttributeValue(emailAttr),
		})
	}
	return users, nil
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}
