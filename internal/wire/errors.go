package wire

import "fmt"

// Error is a protocol level failure carrying a tun error code (03 §7).
type Error struct {
	Code uint32
	Msg  string
}

func (e *Error) Error() string {
	if e.Msg == "" {
		return fmt.Sprintf("tun error %d (%s)", e.Code, CodeName(e.Code))
	}
	return fmt.Sprintf("tun error %d (%s): %s", e.Code, CodeName(e.Code), e.Msg)
}

// NewError builds a protocol error.
func NewError(code uint32, format string, args ...any) *Error {
	return &Error{Code: code, Msg: fmt.Sprintf(format, args...)}
}

// Error codes (03 §7). Numeric values are part of the wire contract.
const (
	CodeOK uint32 = 0

	// 1xxx protocol / link
	CodeBadFrame             uint32 = 1001
	CodeUnsupportedVersion   uint32 = 1002
	CodeHandshakeTimeout     uint32 = 1003
	CodeAuthFailed           uint32 = 1004
	CodeGoaway               uint32 = 1005
	CodeFlowControlViolation uint32 = 1006
	CodeTooManyStreams       uint32 = 1007
	CodeUnknownFrame         uint32 = 1008
	CodeLinkDown             uint32 = 1009
	CodeStreamStuck          uint32 = 1010
	CodeLinkNotReady         uint32 = 1011
	CodeBadHello             uint32 = 1012
	CodeSyncTimeout          uint32 = 1013
	CodeProtocolError        uint32 = 1014

	// 2xxx mesh
	CodeNameTaken             uint32 = 2001
	CodeNameConflictEvicted   uint32 = 2002
	CodeTargetUnreachable     uint32 = 2003
	CodeTooManyHops           uint32 = 2004
	CodePathMismatch          uint32 = 2005
	CodeMemberLimit           uint32 = 2006
	CodeLSAInvalid            uint32 = 2007
	CodeUntrustedOrigin       uint32 = 2008
	CodeStaleSeq              uint32 = 2009
	CodeForwardDisabled       uint32 = 2010
	CodeRouteChanged          uint32 = 2011
	CodeNameConflictAmbiguous uint32 = 2012
	CodeLinkLimit             uint32 = 2013
	CodeTargetNotFound        uint32 = 2014
	CodeOpenSigInvalid        uint32 = 2015

	// 3xxx mapping / target
	CodeLocalPortInUse      uint32 = 3001
	CodePortNotExported     uint32 = 3002
	CodeTargetConnectFailed uint32 = 3003
	CodeMappingNotFound     uint32 = 3004
	CodeMappingLimit        uint32 = 3005
	CodeBindNotAllowed      uint32 = 3006
	CodeTargetOffline       uint32 = 3007
	CodeValidateFailed      uint32 = 3008
	CodeDuplicateMapping    uint32 = 3009
	CodeExportLimit         uint32 = 3010
	CodeConnLimit           uint32 = 3011
	CodeTargetPolicyDenied  uint32 = 3012
	CodeTargetDNSFailed     uint32 = 3013
	CodeSelfLoop            uint32 = 3014
	CodeE2EUnsupported      uint32 = 3015
	CodeE2EFailed           uint32 = 3016
	CodeTargetAddrInvalid   uint32 = 3017
	CodeMappingDeleted      uint32 = 3018
	CodeShuttingDown        uint32 = 3019

	// 4xxx API
	CodeUnauthorized         uint32 = 4001
	CodeForbidden            uint32 = 4002
	CodeBadRequest           uint32 = 4003
	CodeNotFound             uint32 = 4004
	CodeRateLimited          uint32 = 4005
	CodePayloadTooLarge      uint32 = 4006
	CodeInternal             uint32 = 4007
	CodeUnavailable          uint32 = 4008
	CodeMethodNotAllowed     uint32 = 4009
	CodeUnsupportedMediaType uint32 = 4010
	CodeDirectoryUnavailable uint32 = 4011

	// 5xxx file transfer
	CodeFileUnsupported      uint32 = 5001
	CodeFilePathInvalid      uint32 = 5002
	CodeFileNotExported      uint32 = 5003
	CodeFileNotFound         uint32 = 5004
	CodeFileExists           uint32 = 5005
	CodeFileNotRegular       uint32 = 5006
	CodeFileTooLarge         uint32 = 5007
	CodeFileNoSpace          uint32 = 5008
	CodeFileChanged          uint32 = 5009
	CodeFileChecksumMismatch uint32 = 5010
	CodeFileResumeInvalid    uint32 = 5011
	CodeFileRateLimitInvalid uint32 = 5012
	CodeFileLimit            uint32 = 5013
	CodeFileIOError          uint32 = 5014
	CodeFileAborted          uint32 = 5015
	CodeFileTimeout          uint32 = 5016
	CodeFileDiscard          uint32 = 5017
)

var codeNames = map[uint32]string{
	CodeOK:                    "OK",
	CodeBadFrame:              "BAD_FRAME",
	CodeUnsupportedVersion:    "UNSUPPORTED_VERSION",
	CodeHandshakeTimeout:      "HANDSHAKE_TIMEOUT",
	CodeAuthFailed:            "AUTH_FAILED",
	CodeGoaway:                "GOAWAY",
	CodeFlowControlViolation:  "FLOW_CONTROL_VIOLATION",
	CodeTooManyStreams:        "TOO_MANY_STREAMS",
	CodeUnknownFrame:          "UNKNOWN_FRAME",
	CodeLinkDown:              "LINK_DOWN",
	CodeStreamStuck:           "STREAM_STUCK",
	CodeLinkNotReady:          "LINK_NOT_READY",
	CodeBadHello:              "BAD_HELLO",
	CodeSyncTimeout:           "SYNC_TIMEOUT",
	CodeProtocolError:         "PROTOCOL_ERROR",
	CodeNameTaken:             "NAME_TAKEN",
	CodeNameConflictEvicted:   "NAME_CONFLICT_EVICTED",
	CodeTargetUnreachable:     "TARGET_UNREACHABLE",
	CodeTooManyHops:           "TOO_MANY_HOPS",
	CodePathMismatch:          "PATH_MISMATCH",
	CodeMemberLimit:           "MEMBER_LIMIT",
	CodeLSAInvalid:            "LSA_INVALID",
	CodeUntrustedOrigin:       "UNTRUSTED_ORIGIN",
	CodeStaleSeq:              "STALE_SEQ",
	CodeForwardDisabled:       "FORWARD_DISABLED",
	CodeRouteChanged:          "ROUTE_CHANGED",
	CodeNameConflictAmbiguous: "NAME_CONFLICT_AMBIGUOUS",
	CodeLinkLimit:             "LINK_LIMIT",
	CodeTargetNotFound:        "TARGET_NOT_FOUND",
	CodeOpenSigInvalid:        "OPEN_SIG_INVALID",
	CodeLocalPortInUse:        "LOCAL_PORT_IN_USE",
	CodePortNotExported:       "PORT_NOT_EXPORTED",
	CodeTargetConnectFailed:   "TARGET_CONNECT_FAILED",
	CodeMappingNotFound:       "MAPPING_NOT_FOUND",
	CodeMappingLimit:          "MAPPING_LIMIT",
	CodeBindNotAllowed:        "BIND_NOT_ALLOWED",
	CodeTargetOffline:         "TARGET_OFFLINE",
	CodeValidateFailed:        "VALIDATE_FAILED",
	CodeDuplicateMapping:      "DUPLICATE_MAPPING",
	CodeExportLimit:           "EXPORT_LIMIT",
	CodeConnLimit:             "CONN_LIMIT",
	CodeTargetPolicyDenied:    "TARGET_POLICY_DENIED",
	CodeTargetDNSFailed:       "TARGET_DNS_FAILED",
	CodeSelfLoop:              "SELF_LOOP",
	CodeE2EUnsupported:        "E2E_UNSUPPORTED",
	CodeE2EFailed:             "E2E_FAILED",
	CodeTargetAddrInvalid:     "TARGET_ADDR_INVALID",
	CodeMappingDeleted:        "MAPPING_DELETED",
	CodeShuttingDown:          "SHUTTING_DOWN",
	CodeUnauthorized:          "UNAUTHORIZED",
	CodeForbidden:             "FORBIDDEN",
	CodeBadRequest:            "BAD_REQUEST",
	CodeNotFound:              "NOT_FOUND",
	CodeRateLimited:           "RATE_LIMITED",
	CodePayloadTooLarge:       "PAYLOAD_TOO_LARGE",
	CodeInternal:              "INTERNAL",
	CodeUnavailable:           "UNAVAILABLE",
	CodeMethodNotAllowed:      "METHOD_NOT_ALLOWED",
	CodeUnsupportedMediaType:  "UNSUPPORTED_MEDIA_TYPE",
	CodeDirectoryUnavailable:  "DIRECTORY_UNAVAILABLE",
	CodeFileUnsupported:       "FILE_UNSUPPORTED",
	CodeFilePathInvalid:       "FILE_PATH_INVALID",
	CodeFileNotExported:       "FILE_NOT_EXPORTED",
	CodeFileNotFound:          "FILE_NOT_FOUND",
	CodeFileExists:            "FILE_EXISTS",
	CodeFileNotRegular:        "FILE_NOT_REGULAR",
	CodeFileTooLarge:          "FILE_TOO_LARGE",
	CodeFileNoSpace:           "FILE_NO_SPACE",
	CodeFileChanged:           "FILE_CHANGED",
	CodeFileChecksumMismatch:  "FILE_CHECKSUM_MISMATCH",
	CodeFileResumeInvalid:     "FILE_RESUME_INVALID",
	CodeFileRateLimitInvalid:  "FILE_RATE_LIMIT_INVALID",
	CodeFileLimit:             "FILE_LIMIT",
	CodeFileIOError:           "FILE_IO_ERROR",
	CodeFileAborted:           "FILE_ABORTED",
	CodeFileTimeout:           "FILE_TIMEOUT",
	CodeFileDiscard:           "FILE_DISCARD",
}

// CodeName returns the canonical upper-case name of a code.
func CodeName(code uint32) string {
	if n, ok := codeNames[code]; ok {
		return n
	}
	return "UNKNOWN"
}

// APICode returns the lower snake_case string code used by the HTTP API.
func APICode(code uint32) string {
	name := CodeName(code)
	if name == "UNKNOWN" {
		return "internal"
	}
	out := make([]byte, 0, len(name))
	for i := 0; i < len(name); i++ {
		c := name[i]
		if c == '_' {
			out = append(out, '_')
			continue
		}
		if c >= 'A' && c <= 'Z' {
			c = c - 'A' + 'a'
		}
		out = append(out, c)
	}
	return string(out)
}

// CodeOf extracts the numeric code from an error, or 0 when it is not a
// protocol error.
func CodeOf(err error) uint32 {
	if err == nil {
		return CodeOK
	}
	if pe, ok := err.(*Error); ok {
		return pe.Code
	}
	return CodeInternal
}
