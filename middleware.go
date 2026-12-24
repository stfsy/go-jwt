package gojwt

import (
	"encoding/json"
	"fmt"
	"net/http"
)

// ErrorHandler writes an HTTP error response when JWT authentication fails.
// Middleware sets the "WWW-Authenticate: Bearer" header before invoking ErrorHandler.
type ErrorHandler func(w http.ResponseWriter, r *http.Request, err error)

// MiddlewareConfig configures the JWT authentication middleware.
type MiddlewareConfig struct {
	// Validator verifies incoming bearer JWTs (required).
	Validator *Validator
	// Skip optionally bypasses JWT validation for selected requests.
	// Prefer route-level wrapping with Wrap over a global Skip predicate.
	// When using Skip, match exact cleaned paths and HTTP methods and fail closed if r.URL == nil.
	Skip func(r *http.Request) bool
	// ErrorHandler customizes 401 Unauthorized responses on validation failure.
	// When nil, Middleware writes a generic JSON 401 Unauthorized response without leaking err details.
	ErrorHandler ErrorHandler
}

// Middleware validates asymmetric JWTs on incoming HTTP requests, attaches validated Claims
// to the request context, and returns 401 Unauthorized responses on failure.
// Use Wrap for standard net/http handlers or ServeHTTP(w, r, next) for chained middleware stacks.
type Middleware struct {
	validator    *Validator
	skip         func(r *http.Request) bool
	errorHandler ErrorHandler
}

// NewMiddleware creates a new JWT authentication Middleware.
func NewMiddleware(cfg MiddlewareConfig) (*Middleware, error) {
	if cfg.Validator == nil {
		return nil, fmt.Errorf("jwt middleware: validator is required")
	}
	return &Middleware{
		validator:    cfg.Validator,
		skip:         cfg.Skip,
		errorHandler: cfg.ErrorHandler,
	}, nil
}

// ServeHTTP enforces JWT authentication and wraps r's context with validated Claims.
func (m *Middleware) ServeHTTP(w http.ResponseWriter, r *http.Request, next http.HandlerFunc) {
	if w == nil {
		return
	}
	if m == nil || m.validator == nil {
		w.Header().Set("WWW-Authenticate", "Bearer")
		writeUnauthorizedJSON(w, "INVALID_JWT", "valid bearer token is required")
		return
	}
	if m.skip != nil && r != nil && r.URL != nil && m.skip(r) {
		if next != nil {
			next(w, r)
		}
		return
	}

	claims, err := m.validator.ValidateRequest(r)
	if err != nil {
		w.Header().Set("WWW-Authenticate", "Bearer")
		if m.errorHandler != nil {
			m.errorHandler(w, r, err)
			return
		}
		writeUnauthorizedJSON(w, "INVALID_JWT", "valid bearer token is required")
		return
	}

	if next != nil {
		ctx := WithClaims(r.Context(), claims)
		next(w, r.WithContext(ctx))
	}
}

// Wrap adapts Middleware for use with standard net/http routers.
func (m *Middleware) Wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var nextFunc http.HandlerFunc
		if next != nil {
			nextFunc = next.ServeHTTP
		}
		m.ServeHTTP(w, r, nextFunc)
	})
}

type unauthorizedResponse struct {
	Status  int    `json:"status"`
	Code    string `json:"code"`
	Message string `json:"message"`
}

func writeUnauthorizedJSON(w http.ResponseWriter, code, message string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusUnauthorized)
	_ = json.NewEncoder(w).Encode(unauthorizedResponse{
		Status:  http.StatusUnauthorized,
		Code:    code,
		Message: message,
	})
}
