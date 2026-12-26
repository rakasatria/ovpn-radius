package radiusclient

import (
	"crypto/hmac"
	"crypto/md5"
	"encoding/binary"
	"strings"

	"layeh.com/radius"
	"layeh.com/radius/rfc2866"
	"layeh.com/radius/rfc2869"
)

// SetMessageAuthenticator computes and sets RFC 3579 Message-Authenticator (Type 80) on a RADIUS packet.
// Per Blast-RADIUS (CVE-2024-3596 / draft-ietf-radext-deprecating-radius) guidance, Message-Authenticator
// is placed as the FIRST attribute in the packet before computing HMAC-MD5.
func SetMessageAuthenticator(p *radius.Packet) error {
	var zero [16]byte
	// Remove any existing Message-Authenticator and prepend zeroed 16-byte placeholder at index 0.
	p.Attributes.Del(rfc2869.MessageAuthenticator_Type)
	zeroAttr, err := radius.NewBytes(zero[:])
	if err != nil {
		return err
	}
	p.Attributes = append(radius.Attributes{{Type: rfc2869.MessageAuthenticator_Type, Attribute: zeroAttr}}, p.Attributes...)

	raw, err := p.MarshalBinary()
	if err != nil {
		return err
	}

	// RFC 5176 / RFC 2866: Request packets using MD5 Request Authenticator use 16 zero bytes
	// in the Authenticator field when computing Message-Authenticator.
	switch p.Code {
	case radius.CodeAccountingRequest, radius.CodeDisconnectRequest, radius.CodeCoARequest:
		copy(raw[4:20], zero[:])
	}

	mac := hmac.New(md5.New, p.Secret)
	mac.Write(raw)
	sum := mac.Sum(nil)

	sumAttr, err := radius.NewBytes(sum)
	if err != nil {
		return err
	}
	p.Attributes[0] = &radius.AVP{Type: rfc2869.MessageAuthenticator_Type, Attribute: sumAttr}
	return nil
}

// VerifyMessageAuthenticator verifies RFC 3579 Message-Authenticator if present in raw wire packet.
// Enforces exact wire length, rejects duplicate Type 80 attributes (RFC 3579 Section 3.2),
// and rejects unknown packet codes. Returns (present, valid).
func VerifyMessageAuthenticator(raw []byte, requestAuth [16]byte, secret []byte) (bool, bool) {
	if len(raw) < 20 {
		return false, false
	}
	pktLen := int(binary.BigEndian.Uint16(raw[2:4]))
	if pktLen < 20 || pktLen != len(raw) {
		return false, false
	}

	// Scan ALL attributes; reject malformed TLV or duplicate Message-Authenticator attributes.
	pos := 20
	foundOffset := -1
	count := 0
	for pos < pktLen {
		if pos+2 > pktLen {
			return false, false
		}
		attrType := raw[pos]
		attrLen := int(raw[pos+1])
		if attrLen < 2 || pos+attrLen > pktLen {
			return false, false
		}
		if radius.Type(attrType) == rfc2869.MessageAuthenticator_Type {
			count++
			if attrLen != 18 || count > 1 {
				return true, false
			}
			foundOffset = pos + 2
		}
		pos += attrLen
	}
	if foundOffset < 0 {
		return false, true
	}

	expected := make([]byte, 16)
	copy(expected, raw[foundOffset:foundOffset+16])

	buf := make([]byte, pktLen)
	copy(buf, raw[:pktLen])
	var zero [16]byte
	copy(buf[foundOffset:foundOffset+16], zero[:])

	code := radius.Code(buf[0])
	switch code {
	case radius.CodeAccessRequest, radius.CodeStatusServer:
		// Uses the request's random Authenticator already in buf[4:20]
	case radius.CodeAccountingRequest, radius.CodeDisconnectRequest, radius.CodeCoARequest:
		copy(buf[4:20], zero[:])
	case radius.CodeAccessAccept, radius.CodeAccessReject, radius.CodeAccessChallenge,
		radius.CodeAccountingResponse, radius.CodeDisconnectACK, radius.CodeDisconnectNAK,
		radius.CodeCoAACK, radius.CodeCoANAK:
		copy(buf[4:20], requestAuth[:])
	default:
		return true, false
	}

	mac := hmac.New(md5.New, secret)
	mac.Write(buf)
	computed := mac.Sum(nil)
	return true, hmac.Equal(expected, computed)
}

// ParseTerminateCause maps human-readable terminate cause strings to RFC 2866 Acct-Terminate-Cause codes.
func ParseTerminateCause(cause string) rfc2866.AcctTerminateCause {
	switch strings.ToLower(strings.TrimSpace(cause)) {
	case "", "user-request", "user_request":
		return rfc2866.AcctTerminateCause_Value_UserRequest
	case "lost-carrier", "lost_carrier":
		return rfc2866.AcctTerminateCause_Value_LostCarrier
	case "lost-service", "lost_service":
		return rfc2866.AcctTerminateCause_Value_LostService
	case "idle-timeout", "idle_timeout":
		return rfc2866.AcctTerminateCause_Value_IdleTimeout
	case "session-timeout", "session_timeout":
		return rfc2866.AcctTerminateCause_Value_SessionTimeout
	case "admin-reset", "admin_reset":
		return rfc2866.AcctTerminateCause_Value_AdminReset
	case "admin-reboot", "admin_reboot":
		return rfc2866.AcctTerminateCause_Value_AdminReboot
	case "port-error", "port_error":
		return rfc2866.AcctTerminateCause_Value_PortError
	case "nas-error", "nas_error":
		return rfc2866.AcctTerminateCause_Value_NASError
	case "nas-request", "nas_request":
		return rfc2866.AcctTerminateCause_Value_NASRequest
	case "nas-reboot", "nas_reboot":
		return rfc2866.AcctTerminateCause_Value_NASReboot
	default:
		return rfc2866.AcctTerminateCause_Value_UserRequest
	}
}
