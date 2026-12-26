package ldapauth

import (
	"crypto/tls"
	"strings"
	"testing"

	"gss.co.id/ovpn-radius/internal/config"
)

func TestBuildUserFilterEscapesInjectionAndSupportsMultiPlaceholder(t *testing.T) {
	f := BuildUserFilter("(|(uid=%s)(mail=%s))", "alice)(|(uid=*")
	if strings.Contains(f, "alice)(|(uid=*") {
		t.Fatalf("LDAP filter injection was not escaped: %s", f)
	}
	if strings.Contains(f, "%!s") || !strings.Contains(f, `\29\28`) {
		t.Fatalf("expected RFC 4515 hex escapes across both placeholders: %s", f)
	}
}

func TestBuildDirectBindIdentityAndCrossDomainRejection(t *testing.T) {
	adCfg := config.LDAPConfig{DirectoryType: "ad", Domain: "corp.example.com"}
	if got, err := BuildDirectBindIdentity(adCfg, "jdoe"); err != nil || got != "jdoe@corp.example.com" {
		t.Fatalf("AD UPN bind mismatch: got %q err=%v", got, err)
	}
	if _, err := BuildDirectBindIdentity(adCfg, "jdoe@evil.other.com"); err == nil {
		t.Fatalf("expected cross-domain AD UPN to be rejected")
	}
	if _, err := BuildDirectBindIdentity(adCfg, `OTHER\jdoe`); err == nil {
		t.Fatalf("expected backslash domain prefix to be rejected")
	}

	openLDAPCfg := config.LDAPConfig{DirectoryType: "openldap", BaseDN: "ou=users,dc=example,dc=com"}
	if got, err := BuildDirectBindIdentity(openLDAPCfg, "alice"); err != nil || got != "uid=alice,ou=users,dc=example,dc=com" {
		t.Fatalf("OpenLDAP DN bind mismatch: got %q err=%v", got, err)
	}
}

func TestTLSConfigSetsServerNameAndPrefersPQCHybrid(t *testing.T) {
	tlsCfg := BuildTLSConfig("ldap.example.com", false)
	if tlsCfg.ServerName != "ldap.example.com" {
		t.Fatalf("expected ServerName ldap.example.com, got %q", tlsCfg.ServerName)
	}
	if len(tlsCfg.CurvePreferences) == 0 || tlsCfg.CurvePreferences[0] != tls.X25519MLKEM768 {
		t.Fatalf("expected X25519MLKEM768 as top TLS curve preference, got %v", tlsCfg.CurvePreferences)
	}
}
