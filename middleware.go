package gojwt

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"unicode"

	kit "github.com/stfsy/go-api-kit/server/handlers"
)

// ErrorHandler formats and writes an HTTP error response when JWT authentication fails.
// Middleware sets the "WWW-Authenticate: Bearer" header and logs the error (without sensitive data)
// before invoking ErrorHandler.
type ErrorHandler func(w http.ResponseWriter, r *http.Request, errType ErrorType, err error)

// MiddlewareConfig configures the JWT authentication middleware.
type MiddlewareConfig struct {
	// Validator verifies incoming bearer JWTs (required).
	Validator *Validator
	// Skip optionally bypasses JWT validation for selected requests.
	// Prefer route-level wrapping with Wrap over a global Skip predicate.
	// When using Skip, match exact cleaned paths and HTTP methods and fail closed if r.URL == nil.
	Skip func(r *http.Request) bool
	// ErrorHandler optionally customizes HTTP error responses on validation failure.
	// When nil, Middleware writes a default go-api-kit 401 Unauthorized response with status code only
	// and no error detail text.
	ErrorHandler ErrorHandler
	// Logger optionally overrides the structured logger used to record authentication failures
	// for troubleshooting (defaults to slog.Default()). Logs never include raw tokens, headers,
	// query parameters, or cookies.
	Logger *slog.Logger
}

// Middleware validates asymmetric JWTs on incoming HTTP requests, attaches validated Claims
// to the request context, logs authentication failures without sensitive data, and writes
// HTTP error responses on failure.
// Use Wrap for standard net/http handlers or ServeHTTP(w, r, next) for chained middleware stacks.
type Middleware struct {
	validator    *Validator
	skip         func(r *http.Request) bool
	errorHandler ErrorHandler
	logger       *slog.Logger
}

// NewMiddleware creates a new JWT authentication Middleware.
func NewMiddleware(cfg MiddlewareConfig) (*Middleware, error) {
	if cfg.Validator == nil {
		return nil, fmt.Errorf("jwt middleware: validator is required")
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	return &Middleware{
		validator:    cfg.Validator,
		skip:         cfg.Skip,
		errorHandler: cfg.ErrorHandler,
		logger:       logger,
	}, nil
}

// ServeHTTP enforces JWT authentication and wraps r's context with validated Claims.
func (m *Middleware) ServeHTTP(w http.ResponseWriter, r *http.Request, next http.HandlerFunc) {
	if w == nil {
		return
	}
	if m == nil || m.validator == nil {
		logAuthFailure(slog.Default(), r, ErrorTypeInternal, fmt.Errorf("jwt middleware is not initialized"))
		w.Header().Set("WWW-Authenticate", "Bearer")
		sendDefaultUnauthorized(w)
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
		errType := ClassifyError(err)
		logger := m.logger
		if logger == nil {
			logger = slog.Default()
		}
		logAuthFailure(logger, r, errType, err)

		w.Header().Set("WWW-Authenticate", "Bearer")
		if m.errorHandler != nil {
			m.errorHandler(w, r, errType, err)
			return
		}
		sendDefaultUnauthorized(w)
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

// logAuthFailure logs structured troubleshooting context for JWT authentication failures
// without recording sensitive data (no raw tokens, Authorization headers, query strings, or cookies).
func logAuthFailure(logger *slog.Logger, r *http.Request, errType ErrorType, err error) {
	if logger == nil {
		return
	}
	ctx := context.Background()
	method := ""
	path := ""
	if r != nil {
		ctx = r.Context()
		method = sanitizeLogValue(r.Method)
		if r.URL != nil {
			path = sanitizeLogValue(r.URL.Path)
		}
	}
	errMsg := ""
	if err != nil {
		errMsg = sanitizeLogValue(err.Error())
	}

	level := slog.LevelWarn
	if errType == ErrorTypeInternal {
		level = slog.LevelError
	}
	logger.Log(
		ctx,
		level,
		"jwt authentication failed",
		slog.String("error_type", string(errType)),
		slog.String("error", errMsg),
		slog.String("method", method),
		slog.String("path", path),
	)
}

func sendDefaultUnauthorized(w http.ResponseWriter) {
	kit.SendStructAsJsonWithStatus(w, kit.HttpError{
		Status: http.StatusUnauthorized,
	}, http.StatusUnauthorized)
}

func sanitizeLogValue(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, s)
}
