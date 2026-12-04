package auth

import (
	"crypto/rand"
	"encoding/base64"
	"net/http"
)

const (
	csrfCookieName = "aigcp_csrf"
	csrfFormField  = "_csrf"
	csrfTokenLen   = 32
)

// GenerateCSRFToken creates a new random CSRF token.
func GenerateCSRFToken() (string, error) {
	b := make([]byte, csrfTokenLen)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.URLEncoding.EncodeToString(b), nil
}

// SetCSRFCookie writes the CSRF token as a cookie.
func SetCSRFCookie(w http.ResponseWriter, token string) {
	http.SetCookie(w, &http.Cookie{
		Name:     csrfCookieName,
		Value:    token,
		Path:     "/",
		HttpOnly: false, // Needs to be readable by forms (set as hidden input on server side)
		SameSite: http.SameSiteStrictMode,
	})
}

// ValidateCSRF checks the CSRF token from the form matches the cookie.
func ValidateCSRF(r *http.Request) bool {
	cookie, err := r.Cookie(csrfCookieName)
	if err != nil {
		return false
	}
	formToken := r.FormValue(csrfFormField)
	if formToken == "" {
		return false
	}
	return cookie.Value == formToken && cookie.Value != ""
}

// EnsureCSRFToken gets existing token from cookie or generates a new one.
func EnsureCSRFToken(w http.ResponseWriter, r *http.Request) string {
	if cookie, err := r.Cookie(csrfCookieName); err == nil && cookie.Value != "" {
		return cookie.Value
	}
	token, err := GenerateCSRFToken()
	if err != nil {
		return ""
	}
	SetCSRFCookie(w, token)
	return token
}
