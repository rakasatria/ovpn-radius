package openvpn

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"strings"
	"sync"
	"testing"
)

func TestManagementClientPasswordWithoutNewlineStatus3AndIsolation(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	var mu sync.Mutex
	active := map[string]ClientInfo{
		"42": {CommonName: "alice", Username: "alice", RealAddress: "203.0.113.10:54321", VirtualAddress: "10.8.0.6", BytesReceived: 102400, BytesSent: 204800, ClientID: "42"},
		"43": {CommonName: "bob", Username: "bob", RealAddress: "203.0.113.11:54322", VirtualAddress: "10.8.0.7", BytesReceived: 55000, BytesSent: 99000, ClientID: "43"},
	}
	var killedCmds []string

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				// Real OpenVPN Management sends "ENTER PASSWORD:" WITHOUT trailing '\n'!
				fmt.Fprint(c, "ENTER PASSWORD:")
				sc := bufio.NewScanner(c)
				if !sc.Scan() || sc.Text() != "mgmtpass" {
					fmt.Fprint(c, "ERROR: bad password\n")
					return
				}
				fmt.Fprint(c, "SUCCESS: password is correct\n")
				fmt.Fprint(c, ">INFO:OpenVPN Management Interface Version 5\n")
				for sc.Scan() {
					line := strings.TrimSpace(sc.Text())
					switch {
					case line == "status 3":
						fmt.Fprint(c, "HEADER\tCLIENT_LIST\tCommon Name\tReal Address\tVirtual Address\tVirtual IPv6 Address\tBytes Received\tBytes Sent\tConnected Since\tConnected Since (time_t)\tUsername\tClient ID\tPeer ID\n")
						mu.Lock()
						for _, cl := range active {
							fmt.Fprintf(c, "CLIENT_LIST\t%s\t%s\t%s\t\t%d\t%d\t2026-12-26 10:00:00\t1798279200\t%s\t%s\t0\n",
								cl.CommonName, cl.RealAddress, cl.VirtualAddress, cl.BytesReceived, cl.BytesSent, cl.Username, cl.ClientID)
						}
						mu.Unlock()
						fmt.Fprint(c, "END\n")
					case strings.HasPrefix(line, "client-kill "):
						cid := strings.TrimPrefix(line, "client-kill ")
						mu.Lock()
						killedCmds = append(killedCmds, line)
						delete(active, cid)
						mu.Unlock()
						fmt.Fprintf(c, "SUCCESS: %s succeeded\n", line)
					case line == "quit":
						return
					}
				}
			}(conn)
		}
	}()

	client := NewManagementClient("tcp", ln.Addr().String(), "mgmtpass")

	// 1. Command injection must be rejected
	if err := client.KillClientByCID(context.Background(), "42\nsignal SIGTERM"); err == nil {
		t.Fatalf("expected KillClientByCID to reject newline injection")
	}
	if err := client.KillByTarget(context.Background(), "alice\nsignal SIGTERM"); err == nil {
		t.Fatalf("expected KillByTarget to reject newline injection")
	}

	// 2. Status 3 returns both alice and bob
	clients, err := client.ListClients(context.Background())
	if err != nil || len(clients) != 2 {
		t.Fatalf("ListClients failed: len=%d err=%v", len(clients), err)
	}

	// 3. Disconnect ONLY alice -> bob MUST stay connected!
	killed, err := client.DisconnectClient(context.Background(), "", "alice", "203.0.113.10:54321", "10.8.0.6")
	if err != nil || killed != 1 {
		t.Fatalf("DisconnectClient(alice) failed: killed=%d err=%v", killed, err)
	}

	remaining, err := client.ListClients(context.Background())
	if err != nil || len(remaining) != 1 || remaining[0].Username != "bob" {
		t.Fatalf("expected bob to remain connected after disconnecting alice, got %+v err=%v", remaining, err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(killedCmds) != 1 || killedCmds[0] != "client-kill 42" {
		t.Fatalf("expected only 'client-kill 42', got %v", killedCmds)
	}
}
