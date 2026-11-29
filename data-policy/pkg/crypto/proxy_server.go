package crypto

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"sync"
	"time"
)

// ProxyServer proxy re-encryption server
type ProxyServer struct {
	pre    *ProxyReEncryption
	mu     sync.RWMutex
	config *ServerConfig
	// Request log
	requestLog []RequestLog
}

// ServerConfig server configuration
type ServerConfig struct {
	Port           string        // service port
	MaxRequests    int           // max concurrent requests
	RequestTimeout time.Duration // request timeout
	LogRequests    bool          // whether to log requests
}

// RequestLog Request log
type RequestLog struct {
	Timestamp time.Time `json:"timestamp"`
	Operation string    `json:"operation"`
	FromID    string    `json:"from_id"`
	ToID      string    `json:"to_id"`
	Success   bool      `json:"success"`
	Error     string    `json:"error,omitempty"`
}

// ReEncryptRequest re-encryption request
type ReEncryptRequest struct {
	Ciphertext *Ciphertext `json:"ciphertext"`
	FromID     string      `json:"from_id"`
	ToID       string      `json:"to_id"`
}

// ReEncryptResponse re-encryption response
type ReEncryptResponse struct {
	Success           bool                   `json:"success"`
	ReEncryptedCt     *ReEncryptedCiphertext `json:"re_encrypted_ciphertext,omitempty"`
	Error             string                 `json:"error,omitempty"`
	ProcessingTime    time.Duration          `json:"processing_time"`
}

// KeyGenerationRequest key generation request
type KeyGenerationRequest struct {
	UserID string `json:"user_id"`
}

// KeyGenerationResponse key generation response
type KeyGenerationResponse struct {
	Success    bool   `json:"success"`
	PublicKeyX string `json:"public_key_x,omitempty"`
	PublicKeyY string `json:"public_key_y,omitempty"`
	Error      string `json:"error,omitempty"`
}

// ReKeyGenerationRequest re-encryption key generation request
type ReKeyGenerationRequest struct {
	FromID     string        `json:"from_id"`
	ToID       string        `json:"to_id"`
	Expiration time.Duration `json:"expiration"`
}

// ReKeyGenerationResponse re-encryption key generation response
type ReKeyGenerationResponse struct {
	Success bool   `json:"success"`
	KeyID   string `json:"key_id,omitempty"`
	Error   string `json:"error,omitempty"`
}

// ReEncryptionPolicy re-encryption policy
type ReEncryptionPolicy struct {
	// Policy ID
	PolicyID string
	// Source user ID
	FromID string
	// Target user ID
	ToID string
	// Policy creation time
	CreatedAt time.Time
	// Policy expiration time
	ExpiresAt time.Time
	// Whether enabled
	Enabled bool
	// Usage limit
	MaxUsage int
	// Current usage count
	CurrentUsage int
}

// ServerStats server statistics
type ServerStats struct {
	// Total re-encryption count
	TotalReEncryptions int64
	// Successful re-encryption count
	SuccessfulReEncryptions int64
	// Failed re-encryption count
	FailedReEncryptions int64
	// Policy violation count
	PolicyViolations int64
	// Server start time
	StartTime time.Time
	// Last activity time
	LastActivity time.Time
}

// NewProxyServer creates a new proxy server
func NewProxyServer(pre *ProxyReEncryption, config *ServerConfig) *ProxyServer {
	if config == nil {
		config = &ServerConfig{
			Port:           ":8080",
			MaxRequests:    100,
			RequestTimeout: 30 * time.Second,
			LogRequests:    true,
		}
	}

	return &ProxyServer{
		pre:        pre,
		config:     config,
		requestLog: make([]RequestLog, 0),
	}
}

// SetupRoutes sets up routes and returns the HTTP handler
func (ps *ProxyServer) SetupRoutes() http.Handler {
	mux := http.NewServeMux()

	// Register routes
	mux.HandleFunc("/api/v1/reencrypt", ps.handleReEncrypt)
	mux.HandleFunc("/api/v1/keygen", ps.handleKeyGeneration)
	mux.HandleFunc("/api/v1/rekeygen", ps.handleReKeyGeneration)
	mux.HandleFunc("/api/v1/status", ps.handleStatus)
	mux.HandleFunc("/api/v1/logs", ps.handleLogs)

	// Add middleware
	handler := ps.loggingMiddleware(ps.timeoutMiddleware(mux))
	return handler
}

// Start starts the proxy server
func (ps *ProxyServer) Start() error {
	handler := ps.SetupRoutes()
	log.Printf("Proxy re-encryption server started on port %s", ps.config.Port)
	return http.ListenAndServe(ps.config.Port, handler)
}

// handleReEncrypt handles re-encryption requests
func (ps *ProxyServer) handleReEncrypt(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST method only", http.StatusMethodNotAllowed)
		return
	}

	start := time.Now()
	var req ReEncryptRequest
	var resp ReEncryptResponse

	// Parse request
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		resp = ReEncryptResponse{
			Success:        false,
			Error:          fmt.Sprintf("failed to parse request: %v", err),
			ProcessingTime: time.Since(start),
		}
		ps.logRequest("reencrypt", req.FromID, req.ToID, false, resp.Error)
		ps.sendResponse(w, resp)
		return
	}

	// Get re-encryption key
	reKey, err := ps.pre.GetReEncryptionKey(req.FromID, req.ToID)
	if err != nil {
		resp = ReEncryptResponse{
			Success:        false,
			Error:          fmt.Sprintf("failed to get re-encryption key: %v", err),
			ProcessingTime: time.Since(start),
		}
		ps.logRequest("reencrypt", req.FromID, req.ToID, false, resp.Error)
		ps.sendResponse(w, resp)
		return
	}

	// Perform re-encryption
	reEncryptedCt, err := ps.pre.ReEncrypt(req.Ciphertext, reKey)
	if err != nil {
		resp = ReEncryptResponse{
			Success:        false,
			Error:          fmt.Sprintf("re-encryption failed: %v", err),
			ProcessingTime: time.Since(start),
		}
		ps.logRequest("reencrypt", req.FromID, req.ToID, false, resp.Error)
		ps.sendResponse(w, resp)
		return
	}

	resp = ReEncryptResponse{
		Success:        true,
		ReEncryptedCt:  reEncryptedCt,
		ProcessingTime: time.Since(start),
	}

	ps.logRequest("reencrypt", req.FromID, req.ToID, true, "")
	ps.sendResponse(w, resp)
}

// handleKeyGeneration handles key generation requests
func (ps *ProxyServer) handleKeyGeneration(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST method only", http.StatusMethodNotAllowed)
		return
	}

	var req KeyGenerationRequest
	var resp KeyGenerationResponse

	// Parse request
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		resp = KeyGenerationResponse{
			Success: false,
			Error:   fmt.Sprintf("failed to parse request: %v", err),
		}
		ps.logRequest("keygen", req.UserID, "", false, resp.Error)
		ps.sendResponse(w, resp)
		return
	}

	// Generate key pair
	_, publicKey, err := ps.pre.GenerateKeyPair(req.UserID)
	if err != nil {
		resp = KeyGenerationResponse{
			Success: false,
			Error:   fmt.Sprintf("failed to generate key pair: %v", err),
		}
		ps.logRequest("keygen", req.UserID, "", false, resp.Error)
		ps.sendResponse(w, resp)
		return
	}

	resp = KeyGenerationResponse{
		Success:    true,
		PublicKeyX: publicKey.X.String(),
		PublicKeyY: publicKey.Y.String(),
	}

	ps.logRequest("keygen", req.UserID, "", true, "")
	ps.sendResponse(w, resp)
}

// handleReKeyGeneration handles re-encryption key generation requests
func (ps *ProxyServer) handleReKeyGeneration(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST method only", http.StatusMethodNotAllowed)
		return
	}

	var req ReKeyGenerationRequest
	var resp ReKeyGenerationResponse

	// Parse request
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		resp = ReKeyGenerationResponse{
			Success: false,
			Error:   fmt.Sprintf("failed to parse request: %v", err),
		}
		ps.logRequest("rekeygen", req.FromID, req.ToID, false, resp.Error)
		ps.sendResponse(w, resp)
		return
	}

	// Generate re-encryption key (return value unused to avoid unused-variable warnings)
	_, err := ps.pre.GenerateReEncryptionKey(req.FromID, req.ToID, req.Expiration)
	if err != nil {
		resp = ReKeyGenerationResponse{
			Success: false,
			Error:   fmt.Sprintf("failed to generate re-encryption key: %v", err),
		}
		ps.logRequest("rekeygen", req.FromID, req.ToID, false, resp.Error)
		ps.sendResponse(w, resp)
		return
	}

	keyID := fmt.Sprintf("%s->%s", req.FromID, req.ToID)
	resp = ReKeyGenerationResponse{
		Success: true,
		KeyID:   keyID,
	}

	ps.logRequest("rekeygen", req.FromID, req.ToID, true, "")
	ps.sendResponse(w, resp)
}

// handleStatus handles status query requests
func (ps *ProxyServer) handleStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "GET method only", http.StatusMethodNotAllowed)
		return
	}

	status := map[string]interface{}{
		"status":      "running",
		"timestamp":   time.Now(),
		"requests":    len(ps.requestLog),
		"config":      ps.config,
	}

	ps.sendResponse(w, status)
}

// handleLogs handles log query requests
func (ps *ProxyServer) handleLogs(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "GET method only", http.StatusMethodNotAllowed)
		return
	}

	ps.mu.RLock()
	logs := make([]RequestLog, len(ps.requestLog))
	copy(logs, ps.requestLog)
	ps.mu.RUnlock()

	response := map[string]interface{}{
		"logs":  logs,
		"count": len(logs),
	}

	ps.sendResponse(w, response)
}

// logRequest records a request log entry
func (ps *ProxyServer) logRequest(operation, fromID, toID string, success bool, errorMsg string) {
	if !ps.config.LogRequests {
		return
	}

	ps.mu.Lock()
	defer ps.mu.Unlock()

	logEntry := RequestLog{
		Timestamp: time.Now(),
		Operation: operation,
		FromID:    fromID,
		ToID:      toID,
		Success:   success,
		Error:     errorMsg,
	}

	ps.requestLog = append(ps.requestLog, logEntry)

	// Cap log size; keep the most recent 1000 entries
	if len(ps.requestLog) > 1000 {
		ps.requestLog = ps.requestLog[len(ps.requestLog)-1000:]
	}
}

// sendResponse sends a response
func (ps *ProxyServer) sendResponse(w http.ResponseWriter, data interface{}) {
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(data); err != nil {
		log.Printf("failed to send response: %v", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
	}
}

// loggingMiddleware logging middleware
func (ps *ProxyServer) loggingMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		next.ServeHTTP(w, r)
		log.Printf("%s %s %v", r.Method, r.URL.Path, time.Since(start))
	})
}

// timeoutMiddleware timeout middleware
func (ps *ProxyServer) timeoutMiddleware(next http.Handler) http.Handler {
	return http.TimeoutHandler(next, ps.config.RequestTimeout, "Request timeout")
}

// GetStats returns server statistics
func (ps *ProxyServer) GetStats() map[string]interface{} {
	ps.mu.RLock()
	defer ps.mu.RUnlock()

	successCount := 0
	errorCount := 0
	operationCounts := make(map[string]int)

	for _, log := range ps.requestLog {
		if log.Success {
			successCount++
		} else {
			errorCount++
		}
		operationCounts[log.Operation]++
	}

	return map[string]interface{}{
		"total_requests":    len(ps.requestLog),
		"success_requests":  successCount,
		"error_requests":    errorCount,
		"operation_counts":  operationCounts,
		"server_start_time": time.Now(), // should record the actual start time
	}
}