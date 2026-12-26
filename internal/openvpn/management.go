package openvpn

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"
)

// ClientInfo represents a live connected client reported by OpenVPN Community Edition `status 2`.
type ClientInfo struct {
	CommonName     string    `json:"common_name"`
	RealAddress    string    `json:"real_address"`     // untrusted_ip:untrusted_port
	VirtualAddress string    `json:"virtual_address"`  // Framed-IP-Address
	BytesReceived  int64     `json:"bytes_received"`
	BytesSent      int64     `json:"bytes_sent"`
	ConnectedSince time.Time `json:"connected_since"`
	Username       string    `json:"username"`
	ClientID       string    `json:"client_id"` // OpenVPN CID for `client-kill <cid>`
}

// Killer abstracts disconnecting an OpenVPN client (implemented by ManagementClient and mocked in tests).
type Killer interface {
	DisconnectClient(ctx context.Context, clientID, username, realAddress, framedIP string) (int, error)
	ListClients(ctx context.Context) ([]ClientInfo, error)
}

// ManagementClient talks to the OpenVPN Community Edition Management Interface (TCP or Unix socket).
type ManagementClient struct {
	Network  string // "tcp" or "unix"
	Address  string // e.g. "127.0.0.1:7505" or "/run/openvpn/server.sock"
	Password string
	Timeout  time.Duration
}

func NewManagementClient(network, address, password string) *ManagementClient {
	if network == "" {
		network = "tcp"
	}
	return &ManagementClient{
		Network:  network,
		Address:  address,
		Password: password,
		Timeout:  5 * time.Second,
	}
}

// sanitizeManagementArg prevents command/CRLF injection against the OpenVPN Management Interface.
func sanitizeManagementArg(s string, digitsOnly bool) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", errors.New("empty management argument")
	}
	for _, r := range s {
		if digitsOnly {
			if r < '0' || r > '9' {
				return "", fmt.Errorf("invalid numeric client id %q", s)
			}
			continue
		}
		if r <= 0x20 || r == 0x7f || r == '"' || r == '\'' || r == ';' {
			return "", fmt.Errorf("invalid character in management target")
		}
	}
	return s, nil
}

func (c *ManagementClient) execCommand(ctx context.Context, command string, endMarker string) ([]string, error) {
	if strings.TrimSpace(c.Address) == "" {
		return nil, errors.New("openvpn management address is not configured")
	}
	if strings.ContainsAny(command, "\r\n") {
		return nil, errors.New("invalid management command containing newline")
	}
	timeout := c.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	dialer := &net.Dialer{Timeout: timeout}
	conn, err := dialer.DialContext(ctx, c.Network, c.Address)
	if err != nil {
		return nil, fmt.Errorf("connect openvpn management (%s://%s): %w", c.Network, c.Address, err)
	}
	defer conn.Close()

	deadline := time.Now().Add(timeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = conn.SetDeadline(deadline)

	reader := bufio.NewReader(io.LimitReader(conn, 16<<20))

	// Read banner OR password prompt — real OpenVPN sends "ENTER PASSWORD:" WITHOUT a trailing '\n'!
	initialLine, err := readBannerOrPasswordPrompt(reader)
	if err != nil {
		return nil, fmt.Errorf("read management banner: %w", err)
	}
	if strings.Contains(strings.ToUpper(initialLine), "ENTER PASSWORD:") {
		if strings.ContainsAny(c.Password, "\r\n") {
			return nil, errors.New("invalid management password")
		}
		if _, err := fmt.Fprintf(conn, "%s\n", c.Password); err != nil {
			return nil, fmt.Errorf("send management password: %w", err)
		}
		resp, err := reader.ReadString('\n')
		if err != nil {
			return nil, fmt.Errorf("read management auth response: %w", err)
		}
		if !strings.HasPrefix(resp, "SUCCESS:") {
			return nil, fmt.Errorf("management authentication failed")
		}
		// Drain optional >INFO welcome line after SUCCESS without blocking long
		_ = conn.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
		_, _ = reader.ReadString('\n')
		_ = conn.SetDeadline(deadline)
	}

	if _, err := fmt.Fprintf(conn, "%s\n", command); err != nil {
		return nil, fmt.Errorf("write management command: %w", err)
	}

	var lines []string
	endFound := endMarker == ""
	for {
		l, err := reader.ReadString('\n')
		if err != nil {
			if endFound && len(lines) > 0 {
				break
			}
			return nil, fmt.Errorf("read management response (incomplete before %q): %w", endMarker, err)
		}
		trimmed := strings.TrimRight(l, "\r\n")
		if endMarker != "" && trimmed == endMarker {
			endFound = true
			break
		}
		lines = append(lines, trimmed)
		if endMarker == "" && (strings.HasPrefix(trimmed, "SUCCESS:") || strings.HasPrefix(trimmed, "ERROR:")) {
			endFound = true
			break
		}
	}

	_, _ = fmt.Fprintf(conn, "quit\n")
	return lines, nil
}

// readBannerOrPasswordPrompt reads up to '\n' or immediately returns when "ENTER PASSWORD:" is received without '\n'.
func readBannerOrPasswordPrompt(r *bufio.Reader) (string, error) {
	var sb strings.Builder
	for sb.Len() < 1024 {
		b, err := r.ReadByte()
		if err != nil {
			if sb.Len() > 0 {
				return sb.String(), nil
			}
			return "", err
		}
		sb.WriteByte(b)
		if b == '\n' {
			return sb.String(), nil
		}
		if b == ':' && strings.HasSuffix(strings.ToUpper(sb.String()), "ENTER PASSWORD:") {
			return sb.String(), nil
		}
	}
	return sb.String(), nil
}

// ListClients runs `status 3` (tab-delimited, immune to commas in CN/username) falling back to `status 2` on OpenVPN CE Management Interface.
func (c *ManagementClient) ListClients(ctx context.Context) ([]ClientInfo, error) {
	lines, err := c.execCommand(ctx, "status 3", "END")
	if err == nil {
		if parsed := ParseStatus(lines); len(parsed) > 0 || hasStatusHeader(lines) {
			return parsed, nil
		}
	}
	lines, err = c.execCommand(ctx, "status 2", "END")
	if err != nil {
		return nil, err
	}
	return ParseStatus(lines), nil
}

func hasStatusHeader(lines []string) bool {
	for _, l := range lines {
		if strings.HasPrefix(l, "HEADER\tCLIENT_LIST\t") || strings.HasPrefix(l, "HEADER,CLIENT_LIST,") {
			return true
		}
	}
	return false
}

// ParseStatus parses OpenVPN Community Edition `status 3` (tab-delimited) or `status 2` (comma-delimited) output.
func ParseStatus(lines []string) []ClientInfo {
	return ParseStatusV2(lines)
}

// ParseStatusV2 parses OpenVPN Community Edition `status 2` (CSV) and `status 3` (TSV) output.
func ParseStatusV2(lines []string) []ClientInfo {
	var clients []ClientInfo
	colIdx := map[string]int{}
	sep := ","

	for _, line := range lines {
		if strings.HasPrefix(line, "HEADER\tCLIENT_LIST\t") {
			sep = "\t"
			cols := strings.Split(line, sep)
			for i := 2; i < len(cols); i++ {
				colIdx[strings.TrimSpace(cols[i])] = i - 1
			}
			continue
		}
		if strings.HasPrefix(line, "HEADER,CLIENT_LIST,") {
			sep = ","
			cols := strings.Split(line, sep)
			for i := 2; i < len(cols); i++ {
				colIdx[strings.TrimSpace(cols[i])] = i - 1
			}
			continue
		}
		if !strings.HasPrefix(line, "CLIENT_LIST"+sep) {
			continue
		}
		fields := strings.Split(line, sep)
		getField := func(name string, fallbackIdx int) string {
			if idx, ok := colIdx[name]; ok && idx < len(fields) {
				return strings.TrimSpace(fields[idx])
			}
			if fallbackIdx > 0 && fallbackIdx < len(fields) {
				return strings.TrimSpace(fields[fallbackIdx])
			}
			return ""
		}

		bytesRecv, _ := strconv.ParseInt(getField("Bytes Received", 5), 10, 64)
		bytesSent, _ := strconv.ParseInt(getField("Bytes Sent", 6), 10, 64)
		connEpoch, _ := strconv.ParseInt(getField("Connected Since (time_t)", 8), 10, 64)
		var connTime time.Time
		if connEpoch > 0 {
			connTime = time.Unix(connEpoch, 0).UTC()
		}

		uname := getField("Username", 9)
		cn := getField("Common Name", 1)
		if uname == "" || uname == "UNDEF" {
			uname = cn
		}

		clients = append(clients, ClientInfo{
			CommonName:     cn,
			RealAddress:    getField("Real Address", 2),
			VirtualAddress: getField("Virtual Address", 3),
			BytesReceived:  bytesRecv,
			BytesSent:      bytesSent,
			ConnectedSince: connTime,
			Username:       uname,
			ClientID:       getField("Client ID", 10),
		})
	}
	return clients
}

// KillClientByCID runs `client-kill <cid>` (OpenVPN 2.5+/2.6+ Community Edition).
func (c *ManagementClient) KillClientByCID(ctx context.Context, cid string) error {
	cleanCID, err := sanitizeManagementArg(cid, true)
	if err != nil {
		return err
	}
	lines, err := c.execCommand(ctx, "client-kill "+cleanCID, "")
	if err != nil {
		return err
	}
	for _, l := range lines {
		if strings.HasPrefix(l, "SUCCESS:") {
			return nil
		}
		if strings.HasPrefix(l, "ERROR:") {
			return errors.New(strings.TrimPrefix(l, "ERROR:"))
		}
	}
	return errors.New("unexpected management response to client-kill")
}

// KillByTarget runs `kill <target>` on OpenVPN Management Interface.
func (c *ManagementClient) KillByTarget(ctx context.Context, target string) error {
	cleanTarget, err := sanitizeManagementArg(target, false)
	if err != nil {
		return err
	}
	lines, err := c.execCommand(ctx, "kill "+cleanTarget, "")
	if err != nil {
		return err
	}
	for _, l := range lines {
		if strings.HasPrefix(l, "SUCCESS:") {
			return nil
		}
		if strings.HasPrefix(l, "ERROR:") {
			return errors.New(strings.TrimPrefix(l, "ERROR:"))
		}
	}
	return errors.New("unexpected management response to kill")
}

// DisconnectClient finds STRICTLY matching connected OpenVPN clients and disconnects them via `client-kill` or `kill`.
// When realAddress or framedIP is provided, it will NEVER broaden to kill other sessions or other users!
func (c *ManagementClient) DisconnectClient(ctx context.Context, clientID, username, realAddress, framedIP string) (int, error) {
	if strings.TrimSpace(clientID) != "" {
		if err := c.KillClientByCID(ctx, clientID); err == nil {
			return 1, nil
		}
	}

	clients, err := c.ListClients(ctx)
	if err != nil {
		return 0, err
	}

	killed := 0
	var lastErr error
	for _, cl := range clients {
		if !matchesClientStrict(cl, username, realAddress, framedIP) {
			continue
		}
		if cl.ClientID != "" {
			if err := c.KillClientByCID(ctx, cl.ClientID); err == nil {
				killed++
				continue
			} else {
				lastErr = err
			}
		}
		if cl.RealAddress != "" {
			if err := c.KillByTarget(ctx, cl.RealAddress); err == nil {
				killed++
				continue
			} else {
				lastErr = err
			}
		}
	}
	if killed == 0 && lastErr != nil {
		return 0, lastErr
	}
	return killed, nil
}

func matchesClientStrict(cl ClientInfo, username, realAddress, framedIP string) bool {
	if realAddress == "" && framedIP == "" && username == "" {
		return false
	}
	if realAddress != "" && cl.RealAddress != realAddress {
		return false
	}
	if framedIP != "" && cl.VirtualAddress != framedIP {
		return false
	}
	if username != "" && cl.Username != username && cl.CommonName != username {
		return false
	}
	return true
}

// ClientTarget identifies a specific OpenVPN tunnel instance for positive closure verification.
type ClientTarget struct {
	ClientID       string // OpenVPN numeric CID
	RealAddress    string // untrusted_ip:untrusted_port
	VirtualAddress string // Framed-IP-Address
	Username       string // VPN username / CommonName
}

// IsEmpty reports whether no identifying fields are set.
func (t ClientTarget) IsEmpty() bool {
	return strings.TrimSpace(t.ClientID) == "" &&
		strings.TrimSpace(t.RealAddress) == "" &&
		strings.TrimSpace(t.VirtualAddress) == "" &&
		strings.TrimSpace(t.Username) == ""
}

// MatchesClient reports whether cl represents the same targeted OpenVPN tunnel.
func MatchesClient(cl ClientInfo, t ClientTarget) bool {
	if t.IsEmpty() {
		return false
	}
	cid := strings.TrimSpace(t.ClientID)
	realAddr := strings.TrimSpace(t.RealAddress)
	virtAddr := strings.TrimSpace(t.VirtualAddress)
	user := strings.TrimSpace(t.Username)

	if cid != "" && cl.ClientID != "" {
		return cl.ClientID == cid
	}
	if realAddr != "" && cl.RealAddress == realAddr {
		return true
	}
	userMatches := func() bool {
		return user != "" && (cl.Username == user || (cl.Username == "" && cl.CommonName == user))
	}
	if virtAddr != "" {
		if cl.VirtualAddress == virtAddr && (user == "" || userMatches()) {
			return true
		}
		if cl.VirtualAddress == "" && cid == "" && realAddr == "" && userMatches() {
			return true
		}
		return false
	}
	if cid == "" && realAddr == "" && userMatches() {
		return true
	}
	return false
}

// ConfirmClientClosed polls killer.ListClients in a bounded loop and returns nil ONLY when
// ListClients succeeds AND no connected client entry still matches target.
// Any management read failure or still-present entry returns a non-nil error.
func ConfirmClientClosed(ctx context.Context, killer Killer, target ClientTarget, maxChecks int, pollDelay time.Duration) error {
	if killer == nil {
		return errors.New("openvpn management killer is nil")
	}
	if target.IsEmpty() {
		return errors.New("empty client target for closure verification")
	}
	if maxChecks <= 0 {
		maxChecks = 3
	}
	if pollDelay <= 0 {
		pollDelay = 35 * time.Millisecond
	}

	var lastErr error
	for attempt := 0; attempt < maxChecks; attempt++ {
		if attempt > 0 {
			timer := time.NewTimer(pollDelay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return fmt.Errorf("closure verification cancelled: %w", ctx.Err())
			case <-timer.C:
			}
		}
		clients, err := killer.ListClients(ctx)
		if err != nil {
			lastErr = fmt.Errorf("management status read failed: %w", err)
			continue
		}
		stillAlive := false
		for _, cl := range clients {
			if MatchesClient(cl, target) {
				stillAlive = true
				break
			}
		}
		if !stillAlive {
			return nil
		}
		lastErr = errors.New("target tunnel still listed in management status")
	}
	return lastErr
}
