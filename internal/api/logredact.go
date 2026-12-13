package api

import "strings"

// maxLoggedPathBytes caps the request path written to the access log.
// Clients choose the path; real routes are well under this.
const maxLoggedPathBytes = 256

// tokenPathSegments name the path segments followed by a secret in the public
// URLs: /api/v1/heartbeat/{token}, /status/{token}, /verify-email/{token}.
// Anyone who knows a heartbeat token can record pings for the monitor, a
// status page token opens the page and a verification token confirms an
// address, so they must not reach the logs.
var tokenPathSegments = []string{"heartbeat", "status", "verify-email"}

// logPath returns the request path as it may be logged: everything after a
// token segment (see tokenPathSegments, matched case-insensitively wherever
// it appears, so unrouted or unclean variants such as /status//x or
// /status/a/b are covered too) is replaced with "{token}", and the result is
// capped at maxLoggedPathBytes.
func logPath(p string) string {
	segs := strings.Split(p, "/")
	for i := 0; i < len(segs)-1; i++ {
		if isTokenSegment(segs[i]) {
			segs = append(segs[:i+1], "{token}")
			break
		}
	}
	out := strings.Join(segs, "/")
	if len(out) > maxLoggedPathBytes {
		out = strings.ToValidUTF8(out[:maxLoggedPathBytes], "") + "..."
	}
	return out
}

func isTokenSegment(s string) bool {
	for _, t := range tokenPathSegments {
		if strings.EqualFold(s, t) {
			return true
		}
	}
	return false
}
