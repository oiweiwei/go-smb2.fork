package smb2

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/oiweiwei/go-smb2.fork/internal/ntlm"
	"github.com/oiweiwei/go-smb2.fork/internal/spnego"

	. "github.com/oiweiwei/go-smb2.fork/internal/erref"
	. "github.com/oiweiwei/go-smb2.fork/internal/smb2"
)

// forgingServer negotiates SMB 2.1 and sends a real NTLM challenge, then answers the final
// SESSION_SETUP with an unsigned success, as an on-path peer without the password would.
func forgingServer(conn net.Conn, sessionFlags uint16) {
	defer conn.Close()
	tr := direct(conn)
	srv := ntlm.NewServer("server")
	setups := 0
	for {
		n, err := tr.ReadSize()
		if err != nil {
			return
		}
		req := make([]byte, n)
		if _, err := tr.Read(req); err != nil {
			return
		}
		p := PacketCodec(req)
		hdr := PacketHeader{MessageId: p.MessageId(), CreditRequestResponse: 64, Flags: SMB2_FLAGS_SERVER_TO_REDIR, SessionId: 1}
		var res Encoder
		switch p.Command() {
		case SMB2_NEGOTIATE:
			hdr.SessionId = 0
			res = &NegotiateResponse{PacketHeader: hdr, SecurityMode: SMB2_NEGOTIATE_SIGNING_ENABLED, DialectRevision: SMB210,
				MaxTransactSize: 65536, MaxReadSize: 65536, MaxWriteSize: 65536, SystemTime: &Filetime{}, ServerStartTime: &Filetime{}}
		case SMB2_SESSION_SETUP:
			if setups++; setups == 1 {
				init, err := spnego.DecodeNegTokenInit(SessionSetupRequestDecoder(p.Data()).SecurityBuffer())
				if err != nil {
					return
				}
				cmsg, err := srv.Challenge(init.MechToken)
				if err != nil {
					return
				}
				tok, err := spnego.EncodeNegTokenResp(1, spnego.NlmpOid, cmsg, nil)
				if err != nil {
					return
				}
				hdr.Status = uint32(STATUS_MORE_PROCESSING_REQUIRED)
				res = &SessionSetupResponse{PacketHeader: hdr, SecurityBuffer: tok}
			} else {
				res = &SessionSetupResponse{PacketHeader: hdr, SessionFlags: sessionFlags}
			}
		default:
			return
		}
		pkt := make([]byte, res.Size())
		res.Encode(pkt)
		if _, err := tr.Write(pkt); err != nil {
			return
		}
	}
}

func TestSessionSetupRejectsUnsignedFinalResponse(t *testing.T) {
	for _, tc := range []struct {
		name  string
		flags uint16
	}{
		{"Guest", SMB2_SESSION_FLAG_IS_GUEST},
		{"User", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, server := net.Pipe()
			go forgingServer(server, tc.flags)

			d := &Dialer{
				Negotiator: Negotiator{RequireMessageSigning: true, SpecifiedDialect: SMB210},
				Initiator:  &NTLMInitiator{User: "user", Password: "password"},
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			s, err := d.DialContext(ctx, client)
			if err == nil {
				s.Logoff()
				t.Fatal("session established from an unsigned final SESSION_SETUP response")
			}
			if !strings.Contains(err.Error(), "unverified session setup response") {
				t.Fatalf("err %v, want an unverified session setup response", err)
			}
		})
	}
}
