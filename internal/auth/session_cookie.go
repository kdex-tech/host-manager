package auth

import (
	"context"
	"errors"
	"net/http"

	logf "sigs.k8s.io/controller-runtime/pkg/log"
)

// maxSessionCookieBytes bounds a session or refresh cookie's name and value.
// Browsers keep a cookie of about 4096 bytes, attributes included, and drop
// a larger one without a word; under the bound, the attributes fit too.
const maxSessionCookieBytes = 4000

// ErrSessionCookieTooLarge is returned when a session or refresh cookie
// would exceed maxSessionCookieBytes, so it was not written. See
// kdex-tech/host-manager#313.
var ErrSessionCookieTooLarge = errors.New("session cookie exceeds the size a browser keeps")

// hostSessionCookie is the session or refresh cookie the host writes: host-wide,
// HttpOnly and SameSite=Lax. maxAge -1 deletes it.
func hostSessionCookie(name, value string, secure bool, maxAge int) *http.Cookie {
	return &http.Cookie{
		Name:     name,
		Value:    value,
		Path:     "/",
		MaxAge:   maxAge,
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
	}
}

// SetSessionCookies writes the session cookie and, when refreshToken is set,
// the refresh cookie: every write of either goes through here. If either
// would exceed maxSessionCookieBytes it writes neither, logs the cookie's
// name and size, and returns ErrSessionCookieTooLarge, so the caller fails
// loudly instead of answering with a cookie the browser drops, which loops
// the user through login. A login path renders an error; a refresh path
// keeps the token it has. Host tokens carry no grants, so this guards
// oversized identity claims (#313).
func SetSessionCookies(ctx context.Context, w http.ResponseWriter, cookieName, accessToken, refreshToken string, secure bool) error {
	cookies := []*http.Cookie{hostSessionCookie(cookieName, accessToken, secure, 0)}
	if refreshToken != "" {
		cookies = append(cookies, hostSessionCookie(cookieName+"_refresh", refreshToken, secure, 0))
	}
	for _, c := range cookies {
		if size := len(c.Name) + len(c.Value); size > maxSessionCookieBytes {
			logf.FromContext(ctx).Error(ErrSessionCookieTooLarge, "refusing to write a session cookie",
				"cookie", c.Name, "bytes", size, "max", maxSessionCookieBytes)
			return ErrSessionCookieTooLarge
		}
	}
	for _, c := range cookies {
		http.SetCookie(w, c)
	}
	return nil
}

// ClearSessionCookies deletes the session and refresh cookies.
func ClearSessionCookies(w http.ResponseWriter, cookieName string, secure bool) {
	http.SetCookie(w, hostSessionCookie(cookieName, "", secure, -1))
	ClearRefreshCookie(w, cookieName, secure)
}

// ClearRefreshCookie deletes the refresh cookie only.
func ClearRefreshCookie(w http.ResponseWriter, cookieName string, secure bool) {
	http.SetCookie(w, hostSessionCookie(cookieName+"_refresh", "", secure, -1))
}

// sessionCookieTooLargeMessage is the body of a login refused because its
// session is too large for a browser cookie.
const sessionCookieTooLargeMessage = "Login failed: the session is too large for a browser cookie"

// WriteSessionCookieError answers a login whose session SetSessionCookies
// refused: a server error, never a redirect the browser would loop on
// without the cookie (#313). SetSessionCookies has logged it.
func WriteSessionCookieError(w http.ResponseWriter) {
	http.Error(w, sessionCookieTooLargeMessage, http.StatusInternalServerError)
}
