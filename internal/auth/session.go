package auth

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net/http"
	"strings"
	"time"
)

const (
	sessionCookieName = "aigcp_session"
	sessionDuration   = 24 * time.Hour
)

// SessionManager handles admin session creation and validation.
type SessionManager struct {
	secret       []byte
	secureCookie bool
}

// NewSessionManager creates a session manager with the given HMAC secret.
// If secureCookie is true, cookies are marked Secure (use behind HTTPS).
func NewSessionManager(secret string, secureCookie bool) *SessionManager {
	return &SessionManager{secret: []byte(secret), secureCookie: secureCookie}
}

// CreateSession generates a signed session cookie value for the given user ID.
func (sm *SessionManager) CreateSession(userID, username string) string {
	expiry := time.Now().UTC().Add(sessionDuration).Unix()
	payload := fmt.Sprintf("%s|%s|%d", userID, username, expiry)
	sig := sm.sign(payload)
	return base64.URLEncoding.EncodeToString([]byte(payload + "|" + sig))
}

// ValidateSession parses and verifies a session cookie, returning the principal.
func (sm *SessionManager) ValidateSession(cookieValue string) (*Principal, error) {
	decoded, err := base64.URLEncoding.DecodeString(cookieValue)
	if err != nil {
		return nil, fmt.Errorf("invalid session encoding")
	}

	parts := strings.SplitN(string(decoded), "|", 4)
	if len(parts) != 4 {
		return nil, fmt.Errorf("invalid session format")
	}

	userID := parts[0]
	username := parts[1]
	expiryStr := parts[2]
	sig := parts[3]

	// Verify signature.
	payload := fmt.Sprintf("%s|%s|%s", userID, username, expiryStr)
	if !sm.verify(payload, sig) {
		return nil, fmt.Errorf("invalid session signature")
	}

	// Check expiry.
	var expiry int64
	if _, err := fmt.Sscanf(expiryStr, "%d", &expiry); err != nil {
		return nil, fmt.Errorf("invalid expiry")
	}
	if time.Now().UTC().Unix() > expiry {
		return nil, fmt.Errorf("session expired")
	}

	return &Principal{
		Type:   PrincipalUser,
		ID:     userID,
		Name:   username,
		Scopes: []string{"admin:write", "gateway:use", "audit:read"},
	}, nil
}

// SetSessionCookie writes the session cookie to the response.
func (sm *SessionManager) SetSessionCookie(w http.ResponseWriter, userID, username string) {
	value := sm.CreateSession(userID, username)
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    value,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   int(sessionDuration.Seconds()),
		Secure:   sm.secureCookie,
	})
}

// ClearSessionCookie removes the session cookie.
func (sm *SessionManager) ClearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		MaxAge:   -1,
	})
}

// GetSessionFromRequest extracts and validates the session from a request cookie.
func (sm *SessionManager) GetSessionFromRequest(r *http.Request) (*Principal, error) {
	cookie, err := r.Cookie(sessionCookieName)
	if err != nil {
		return nil, fmt.Errorf("no session cookie")
	}
	return sm.ValidateSession(cookie.Value)
}

func (sm *SessionManager) sign(payload string) string {
	mac := hmac.New(sha256.New, sm.secret)
	mac.Write([]byte(payload))
	return base64.URLEncoding.EncodeToString(mac.Sum(nil))
}

func (sm *SessionManager) verify(payload, sig string) bool {
	expected := sm.sign(payload)
	return hmac.Equal([]byte(expected), []byte(sig))
}
