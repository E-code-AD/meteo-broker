package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Azure/go-amqp"
	gomail "gopkg.in/mail.v2"
)

type notificationLink struct {
	Href string `json:"href"`
	Rel  string `json:"rel"`
	Type string `json:"type"`
}

type notification struct {
	ID         string             `json:"id"`
	PubTime    string             `json:"pubtime"`
	Type       string             `json:"type"`
	Geometry   any                `json:"geometry"`
	Properties map[string]any     `json:"properties"`
	Links      []notificationLink `json:"links"`
}

type appConfig struct {
	amqpURL    string
	username   string
	password   string
	clientID   string
	topics     []string
	maxRetries int
	retryDelay time.Duration
}

type emailConfig struct {
	host          string
	port          string
	username      string
	password      string
	from          string
	recipients    []string
	subjectPrefix string
	enabled       bool
	rateLimit     time.Duration
	maxRetries    int
	retryDelay    time.Duration
}

type emailQueue struct {
	emails   chan emailRequest
	config   emailConfig
	lastSent time.Time
	mutex    sync.Mutex
}

type emailRequest struct {
	subject string
	body    string
	links   []string
}

type oauthConfig struct {
	clientID     string
	clientSecret string
	tokenURL     string
	scope        string
	enabled      bool
}

type oauthToken struct {
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
	ExpiresIn   int    `json:"expires_in"`
	Scope       string `json:"scope"`
}

type tokenManager struct {
	config     oauthConfig
	token      *oauthToken
	expiresAt  time.Time
	mutex      sync.RWMutex
	httpClient *http.Client
}

type circuitBreaker struct {
	failures    int
	lastFailure time.Time
	threshold   int
	timeout     time.Duration
	mutex       sync.RWMutex
}

func newCircuitBreaker(threshold int, timeout time.Duration) *circuitBreaker {
	return &circuitBreaker{
		threshold: threshold,
		timeout:   timeout,
	}
}

func (cb *circuitBreaker) recordSuccess() {
	cb.mutex.Lock()
	defer cb.mutex.Unlock()
	cb.failures = 0
}

func (cb *circuitBreaker) recordFailure() {
	cb.mutex.Lock()
	defer cb.mutex.Unlock()
	cb.failures++
	cb.lastFailure = time.Now()
}

func (cb *circuitBreaker) isOpen() bool {
	cb.mutex.RLock()
	defer cb.mutex.RUnlock()

	if cb.failures < cb.threshold {
		return false
	}

	return time.Since(cb.lastFailure) < cb.timeout
}

func readEmailConfig() emailConfig {
	ec := emailConfig{
		host:          strings.TrimSpace(os.Getenv("SMTP_HOST")),
		port:          strings.TrimSpace(os.Getenv("SMTP_PORT")),
		username:      os.Getenv("SMTP_USERNAME"),
		password:      os.Getenv("SMTP_PASSWORD"),
		from:          strings.TrimSpace(os.Getenv("MAIL_FROM")),
		subjectPrefix: os.Getenv("MAIL_SUBJECT_PREFIX"),
		rateLimit:     60 * time.Second, // Default 1 minute between emails
		maxRetries:    3,
		retryDelay:    5 * time.Minute, // 5 minutes between retries
	}
	to := strings.TrimSpace(os.Getenv("MAIL_TO"))
	if to != "" {
		parts := strings.Split(to, ",")
		for _, p := range parts {
			addr := strings.TrimSpace(p)
			if addr != "" {
				ec.recipients = append(ec.recipients, addr)
			}
		}
	}
	if ec.port == "" {
		ec.port = "587"
	}
	// enable only if minimum required fields are present
	ec.enabled = ec.host != "" && len(ec.recipients) > 0 && ec.from != ""

	// Parse email configuration from environment
	if rateLimitEnv := os.Getenv("EMAIL_RATE_LIMIT_SECONDS"); rateLimitEnv != "" {
		if rateLimitSec, err := strconv.Atoi(rateLimitEnv); err == nil && rateLimitSec > 0 {
			ec.rateLimit = time.Duration(rateLimitSec) * time.Second
		}
	}

	if maxRetriesEnv := os.Getenv("EMAIL_MAX_RETRIES"); maxRetriesEnv != "" {
		if maxRetries, err := strconv.Atoi(maxRetriesEnv); err == nil && maxRetries > 0 {
			ec.maxRetries = maxRetries
		}
	}

	if retryDelayEnv := os.Getenv("EMAIL_RETRY_DELAY_SECONDS"); retryDelayEnv != "" {
		if retryDelaySec, err := strconv.Atoi(retryDelayEnv); err == nil && retryDelaySec > 0 {
			ec.retryDelay = time.Duration(retryDelaySec) * time.Second
		}
	}

	return ec
}

func readOAuthConfig() oauthConfig {
	oc := oauthConfig{
		clientID:     strings.TrimSpace(os.Getenv("OAUTH_CLIENT_ID")),
		clientSecret: strings.TrimSpace(os.Getenv("OAUTH_CLIENT_SECRET")),
		tokenURL:     strings.TrimSpace(os.Getenv("OAUTH_TOKEN_URL")),
		scope:        strings.TrimSpace(os.Getenv("OAUTH_SCOPE")),
	}
	if oc.scope == "" {
		oc.scope = "default"
	}
	oc.enabled = oc.clientID != "" && oc.clientSecret != "" && oc.tokenURL != ""
	return oc
}

func newTokenManager(config oauthConfig) *tokenManager {
	return &tokenManager{
		config:     config,
		httpClient: &http.Client{Timeout: 30 * time.Second},
	}
}

func (tm *tokenManager) getValidToken() (string, error) {
	tm.mutex.RLock()
	if tm.token != nil && time.Now().Before(tm.expiresAt.Add(-30*time.Second)) {
		token := tm.token.AccessToken
		tm.mutex.RUnlock()
		return token, nil
	}
	tm.mutex.RUnlock()

	// Need to refresh token
	return tm.refreshToken()
}

func (tm *tokenManager) refreshToken() (string, error) {
	tm.mutex.Lock()
	defer tm.mutex.Unlock()

	// Double-check in case another goroutine already refreshed
	if tm.token != nil && time.Now().Before(tm.expiresAt.Add(-30*time.Second)) {
		return tm.token.AccessToken, nil
	}

	// Request new token
	data := url.Values{}
	data.Set("grant_type", "client_credentials")
	data.Set("client_id", tm.config.clientID)
	data.Set("client_secret", tm.config.clientSecret)
	data.Set("scope", tm.config.scope)

	req, err := http.NewRequest("POST", tm.config.tokenURL, strings.NewReader(data.Encode()))
	if err != nil {
		return "", fmt.Errorf("failed to create token request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := tm.httpClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("failed to request token: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return "", fmt.Errorf("token request failed with status %d: %s", resp.StatusCode, string(body))
	}

	var token oauthToken
	if err := json.NewDecoder(resp.Body).Decode(&token); err != nil {
		return "", fmt.Errorf("failed to decode token response: %w", err)
	}

	tm.token = &token
	tm.expiresAt = time.Now().Add(time.Duration(token.ExpiresIn) * time.Second)

	log.Printf("OAuth token refreshed, expires at %s", tm.expiresAt.Format(time.RFC3339))
	return token.AccessToken, nil
}

func newEmailQueue(config emailConfig) *emailQueue {
	eq := &emailQueue{
		emails: make(chan emailRequest, 100), // Buffer up to 100 emails
		config: config,
	}

	// Start the email worker
	go eq.emailWorker()

	return eq
}

func (eq *emailQueue) emailWorker() {
	for req := range eq.emails {
		// Rate limiting: ensure minimum time between emails
		eq.mutex.Lock()
		timeSinceLastSent := time.Since(eq.lastSent)
		if timeSinceLastSent < eq.config.rateLimit {
			waitTime := eq.config.rateLimit - timeSinceLastSent
			eq.mutex.Unlock()
			log.Printf("Rate limiting email, waiting %v before sending", waitTime)
			time.Sleep(waitTime)
			eq.mutex.Lock()
		}
		eq.mutex.Unlock()

		// Send email with retry logic
		success := false
		for attempt := 0; attempt < eq.config.maxRetries && !success; attempt++ {
			err := eq.sendEmailWithRetry(req.subject, req.body, req.links, attempt)
			if err == nil {
				success = true
				eq.mutex.Lock()
				eq.lastSent = time.Now()
				eq.mutex.Unlock()
				log.Printf("Email sent successfully: %s", req.subject)
			} else {
				log.Printf("Email send attempt %d failed: %v", attempt+1, err)
				if attempt < eq.config.maxRetries-1 {
					// Wait before retry with exponential backoff
					backoff := eq.config.retryDelay * time.Duration(1<<attempt)
					if backoff > 30*time.Minute {
						backoff = 30 * time.Minute
					}
					log.Printf("Retrying email in %v", backoff)
					time.Sleep(backoff)
				}
			}
		}

		if !success {
			log.Printf("Failed to send email after %d attempts: %s", eq.config.maxRetries, req.subject)
		}
	}
}

func (eq *emailQueue) sendEmail(subject, body string, links []string) {
	if !eq.config.enabled {
		return
	}

	select {
	case eq.emails <- emailRequest{subject: subject, body: body, links: links}:
		// Email queued successfully
	default:
		log.Printf("Email queue full, dropping email: %s", subject)
	}
}

func (eq *emailQueue) sendEmailWithRetry(subject, body string, links []string, attempt int) error {
	return sendEmail(eq.config, subject, body, links)
}

func sendEmail(ec emailConfig, subject string, body string, links []string) error {
	if !ec.enabled {
		return nil
	}

	// Create a new message
	message := gomail.NewMessage()

	// Set email headers
	message.SetHeader("From", ec.from)
	message.SetHeader("To", ec.recipients...)
	if ec.subjectPrefix != "" {
		subject = ec.subjectPrefix + " " + subject
	}
	message.SetHeader("Subject", subject)

	// Add headers to avoid spam filters
	message.SetHeader("X-Mailer", "Aviation Notification Service")
	message.SetHeader("X-Priority", "3") // Normal priority
	message.SetHeader("X-MSMail-Priority", "Normal")
	message.SetHeader("Importance", "Normal")

	// Build plain-text body with proper formatting to avoid spam filters
	var plainBody strings.Builder
	plainBody.WriteString("Aviation Notification Alert\n")
	plainBody.WriteString("=============================\n\n")

	if len(links) > 0 {
		plainBody.WriteString("Related Links:\n")
		for i, u := range links {
			if strings.TrimSpace(u) == "" {
				continue
			}
			plainBody.WriteString(fmt.Sprintf("%d. %s\n", i+1, u))
		}
		plainBody.WriteString("\n")
	}

	plainBody.WriteString("Notification Details:\n")
	plainBody.WriteString("---------------------\n")
	plainBody.WriteString(body)
	plainBody.WriteString("\n\n---\n")
	plainBody.WriteString("This is an automated notification from the Aviation Notification Service.\n")
	plainBody.WriteString("Please do not reply to this email.\n")

	message.SetBody("text/plain", plainBody.String())

	// HTML alternative with proper structure to avoid spam filters
	var htmlBody strings.Builder
	htmlBody.WriteString("<!DOCTYPE html>\n<html>\n<head>\n")
	htmlBody.WriteString("<meta charset=\"UTF-8\">\n")
	htmlBody.WriteString("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\">\n")
	htmlBody.WriteString("<title>Aviation Notification</title>\n")
	htmlBody.WriteString("</head>\n<body style=\"font-family: Arial, sans-serif; line-height: 1.6; color: #333;\">\n")
	htmlBody.WriteString("<div style=\"max-width: 600px; margin: 0 auto; padding: 20px;\">\n")

	htmlBody.WriteString("<h2 style=\"color: #2c5aa0; border-bottom: 2px solid #2c5aa0; padding-bottom: 10px;\">")
	htmlBody.WriteString("Aviation Notification Alert")
	htmlBody.WriteString("</h2>\n")

	if len(links) > 0 {
		htmlBody.WriteString("<h3 style=\"color: #666;\">Related Links:</h3>\n<ul>\n")
		for _, u := range links {
			if strings.TrimSpace(u) == "" {
				continue
			}
			htmlBody.WriteString("<li><a href=\"")
			htmlBody.WriteString(html.EscapeString(u))
			htmlBody.WriteString("\" target=\"_blank\" rel=\"noopener noreferrer\" style=\"color: #2c5aa0; text-decoration: none;\">")
			htmlBody.WriteString(html.EscapeString(u))
			htmlBody.WriteString("</a></li>\n")
		}
		htmlBody.WriteString("</ul>\n")
	}

	htmlBody.WriteString("<h3 style=\"color: #666;\">Notification Details:</h3>\n")
	htmlBody.WriteString("<div style=\"background-color: #f5f5f5; padding: 15px; border-radius: 5px; border-left: 4px solid #2c5aa0;\">\n")
	htmlBody.WriteString("<pre style=\"white-space: pre-wrap; font-family: 'Courier New', monospace; font-size: 12px;\">")
	htmlBody.WriteString(html.EscapeString(body))
	htmlBody.WriteString("</pre>\n")
	htmlBody.WriteString("</div>\n")

	htmlBody.WriteString("<hr style=\"margin: 20px 0; border: none; border-top: 1px solid #ddd;\">\n")
	htmlBody.WriteString("<p style=\"font-size: 12px; color: #666; text-align: center;\">")
	htmlBody.WriteString("This is an automated notification from the Aviation Notification Service.<br>")
	htmlBody.WriteString("Please do not reply to this email.")
	htmlBody.WriteString("</p>\n")

	htmlBody.WriteString("</div>\n</body>\n</html>")
	message.AddAlternative("text/html", htmlBody.String())

	// Parse port to int
	portInt, err := strconv.Atoi(ec.port)
	if err != nil {
		return fmt.Errorf("invalid SMTP_PORT: %w", err)
	}

	// Set up the SMTP dialer
	dialer := gomail.NewDialer(ec.host, portInt, ec.username, ec.password)

	// Send the email
	if err := dialer.DialAndSend(message); err != nil {
		return err
	}
	return nil
}

// addSubscriptionKeyToURL appends a subscription key query param if configured
func addSubscriptionKeyToURL(rawURL string) string {
	sk := strings.TrimSpace(os.Getenv("APIM_SUBSCRIPTION_KEY"))
	if sk == "" {
		return rawURL
	}
	paramName := strings.TrimSpace(os.Getenv("APIM_SUBSCRIPTION_PARAM"))
	if paramName == "" {
		paramName = "subscription-key"
	}
	// avoid double-adding if already present (case-sensitive match on name)
	if strings.Contains(rawURL, paramName+"=") {
		return rawURL
	}
	sep := "?"
	if strings.Contains(rawURL, "?") {
		sep = "&"
	}
	return rawURL + sep + paramName + "=" + sk
}

// makeRedirectURL builds an absolute redirect URL to /r that encodes the target URL
// Uses REDIRECT_BASE_URL if set (e.g., https://my-host:8080), otherwise falls back to
// returning the original URL with subscription key appended.
func makeRedirectURL(target string) string {
	base := strings.TrimSpace(os.Getenv("REDIRECT_BASE_URL"))
	if base == "" {
		return addSubscriptionKeyToURL(target)
	}
	// ensure no trailing slash
	if strings.HasSuffix(base, "/") {
		base = strings.TrimRight(base, "/")
	}
	return base + "/r?u=" + url.QueryEscape(target)
}

// makeProxyURL builds an absolute proxy URL to /p that encodes the target URL
func makeProxyURL(target string) string {
	base := strings.TrimSpace(os.Getenv("REDIRECT_BASE_URL"))
	if base == "" {
		return target
	}
	if strings.HasSuffix(base, "/") {
		base = strings.TrimRight(base, "/")
	}
	return base + "/p?u=" + url.QueryEscape(target)
}

func useProxyLinks() bool {
	v := strings.TrimSpace(os.Getenv("PROXY_LINKS"))
	return strings.EqualFold(v, "true") || v == "1" || strings.EqualFold(v, "yes")
}

func readConfig() (appConfig, error) {
	cfg := appConfig{
		amqpURL:    firstNonEmpty(os.Getenv("AMQP_URL"), "amqps://aviation-notifications.service.metoffice.gov.uk"),
		username:   firstNonEmpty(os.Getenv("AMQP_USERNAME"), "subscriber"),
		password:   firstNonEmpty(os.Getenv("AMQP_PASSWORD"), "PUBLICACCESS"),
		clientID:   os.Getenv("AMQP_CLIENT_ID"),
		maxRetries: 5,
		retryDelay: 30 * time.Second,
	}
	topicsEnv := os.Getenv("AMQP_TOPICS")
	if topicsEnv == "" {
		cfg.topics = []string{"MO.VAAC.London.QVA.1-0/collections/qva_deterministic"}
	} else {
		parts := strings.Split(topicsEnv, ",")
		for _, p := range parts {
			trimmed := strings.TrimSpace(p)
			if trimmed != "" {
				cfg.topics = append(cfg.topics, trimmed)
			}
		}
	}
	// Ensure topic:// prefix for all topics
	for i, t := range cfg.topics {
		if !strings.HasPrefix(t, "topic://") {
			cfg.topics[i] = "topic://" + t
		}
	}

	if cfg.clientID == "" {
		return cfg, errors.New("AMQP_CLIENT_ID is required (unique per subscriber)")
	}

	// Parse retry configuration from environment
	if maxRetriesEnv := os.Getenv("AMQP_MAX_RETRIES"); maxRetriesEnv != "" {
		if maxRetries, err := strconv.Atoi(maxRetriesEnv); err == nil && maxRetries > 0 {
			cfg.maxRetries = maxRetries
		}
	}

	if retryDelayEnv := os.Getenv("AMQP_RETRY_DELAY_SECONDS"); retryDelayEnv != "" {
		if retryDelaySec, err := strconv.Atoi(retryDelayEnv); err == nil && retryDelaySec > 0 {
			cfg.retryDelay = time.Duration(retryDelaySec) * time.Second
		}
	}

	return cfg, nil
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func main() {
	cfg, err := readConfig()
	if err != nil {
		log.Fatal(err)
	}
	emailCfg := readEmailConfig()
	oauthCfg := readOAuthConfig()

	// Initialize email queue if email is enabled
	var emailQueue *emailQueue
	if emailCfg.enabled {
		emailQueue = newEmailQueue(emailCfg)
		log.Printf("Email queue initialized with rate limit: %v, max retries: %d", emailCfg.rateLimit, emailCfg.maxRetries)
	}

	var tokenMgr *tokenManager
	if oauthCfg.enabled {
		tokenMgr = newTokenManager(oauthCfg)
		log.Printf("OAuth 2.0 enabled for client_id=%s", oauthCfg.clientID)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	// start health server
	healthPort := os.Getenv("HEALTH_PORT")
	if strings.TrimSpace(healthPort) == "" {
		healthPort = "8080"
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("ok"))
	})
	// simple redirector: /r?u=<url>
	mux.HandleFunc("/r", func(w http.ResponseWriter, r *http.Request) {
		u := strings.TrimSpace(r.URL.Query().Get("u"))
		if u == "" {
			http.Error(w, "missing u", http.StatusBadRequest)
			return
		}
		// allow only https to the known gateway host
		if !strings.HasPrefix(u, "https://gateway.api-management.metoffice.cloud/") {
			http.Error(w, "forbidden host", http.StatusForbidden)
			return
		}
		target := addSubscriptionKeyToURL(u)
		http.Redirect(w, r, target, http.StatusFound)
	})
	// proxy fetcher: /p?u=<url> — injects OAuth Bearer token and returns response body
	mux.HandleFunc("/p", func(w http.ResponseWriter, r *http.Request) {
		u := strings.TrimSpace(r.URL.Query().Get("u"))
		if u == "" {
			http.Error(w, "missing u", http.StatusBadRequest)
			return
		}
		if !strings.HasPrefix(u, "https://gateway.api-management.metoffice.cloud/") {
			http.Error(w, "forbidden host", http.StatusForbidden)
			return
		}
		req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, u, nil)
		if err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		// Inject OAuth Bearer token if available
		if tokenMgr != nil {
			token, err := tokenMgr.getValidToken()
			if err != nil {
				log.Printf("Failed to get OAuth token: %v", err)
				http.Error(w, "authentication failed", http.StatusUnauthorized)
				return
			}
			req.Header.Set("Authorization", "Bearer "+token)
		}

		// Fallback to static API key if OAuth not available
		apiKey := strings.TrimSpace(os.Getenv("APIM_SUBSCRIPTION_KEY"))
		if apiKey != "" {
			req.Header.Set("Ocp-Apim-Subscription-Key", apiKey)
			req.Header.Set("apikey", apiKey)
		}
		client := &http.Client{Timeout: 30 * time.Second}
		resp, err := client.Do(req)
		if err != nil {
			http.Error(w, "upstream error", http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		// Pass through status and key headers
		for k, vv := range resp.Header {
			// Copy selected headers
			if strings.EqualFold(k, "Content-Type") || strings.EqualFold(k, "Content-Disposition") || strings.EqualFold(k, "Content-Length") || strings.EqualFold(k, "Cache-Control") {
				for _, v := range vv {
					w.Header().Add(k, v)
				}
			}
		}
		w.WriteHeader(resp.StatusCode)
		io.Copy(w, resp.Body)
	})
	srv := &http.Server{Addr: ":" + healthPort, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() {
		log.Printf("Health server listening on :%s\n", healthPort)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Printf("health server error: %v\n", err)
		}
	}()

	tlsConfig := &tls.Config{}
	connOpts := amqp.ConnOptions{
		SASLType:    amqp.SASLTypePlain(cfg.username, cfg.password),
		ContainerID: cfg.clientID,
		TLSConfig:   tlsConfig,
		// Add keep-alive to help detect connection issues sooner
		IdleTimeout: 60 * time.Second,
	}

	log.Printf("Connecting to %s as %s (clientID=%s)\n", cfg.amqpURL, cfg.username, cfg.clientID)
	client, err := amqp.Dial(ctx, cfg.amqpURL, &connOpts)
	if err != nil {
		log.Fatalf("dial: %v", err)
	}
	defer client.Close()

	// Start connection monitoring and heartbeat goroutine
	go func() {
		healthTicker := time.NewTicker(300 * time.Second)
		heartbeatTicker := time.NewTicker(310 * time.Second) // Send heartbeat every 610 seconds
		defer healthTicker.Stop()
		defer heartbeatTicker.Stop()

		for {
			select {
			case <-ctx.Done():
				return
			case <-healthTicker.C:
				// Check if connection is still alive by trying to create a temporary session
				tempCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				tempSession, err := client.NewSession(tempCtx, nil)
				cancel()

				if err != nil {
					log.Printf("Connection health check failed: %v", err)
				} else {
					tempSession.Close(context.Background())
					log.Printf("Connection health check passed")
				}
			case <-heartbeatTicker.C:
				// Send a heartbeat to keep the connection alive
				// This is done by creating a temporary sender and sending a ping-like message
				tempCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				tempSession, err := client.NewSession(tempCtx, nil)
				if err != nil {
					log.Printf("Heartbeat session creation failed: %v", err)
					cancel()
					continue
				}

				// Create a temporary sender to a dummy topic to trigger network activity
				tempSender, err := tempSession.NewSender(tempCtx, "temp://heartbeat", nil)
				if err != nil {
					log.Printf("Heartbeat sender creation failed: %v", err)
					tempSession.Close(context.Background())
					cancel()
					continue
				}

				// Close the sender and session - this creates network activity that serves as heartbeat
				tempSender.Close(context.Background())
				tempSession.Close(context.Background())
				cancel()
				log.Printf("Heartbeat sent successfully")
			}
		}
	}()

	session, err := client.NewSession(ctx, nil)
	if err != nil {
		log.Fatalf("session: %v", err)
	}

	type recvPair struct {
		topic    string
		receiver *amqp.Receiver
	}
	var receivers []recvPair
	for _, topic := range cfg.topics {
		r, err := session.NewReceiver(ctx, topic, nil)
		if err != nil {
			log.Fatalf("receiver(%s): %v", topic, err)
		}
		receivers = append(receivers, recvPair{topic: topic, receiver: r})
		log.Printf("Subscribed to topic: %s\n", topic)
	}

	for _, rp := range receivers {
		rp := rp
		go func() {
			consecutiveErrors := 0
			maxConsecutiveErrors := 10
			circuitBreaker := newCircuitBreaker(cfg.maxRetries, cfg.retryDelay) // Use config values

			for {
				select {
				case <-ctx.Done():
					return
				default:
				}

				// Check circuit breaker before attempting to receive
				if circuitBreaker.isOpen() {
					log.Printf("Circuit breaker open for %s, waiting before retry", rp.topic)
					select {
					case <-ctx.Done():
						return
					case <-time.After(10 * time.Second):
						continue
					}
				}

				// Block until a message or context cancellation
				msg, err := rp.receiver.Receive(ctx, nil)
				if err != nil {
					if ctx.Err() != nil {
						return
					}

					consecutiveErrors++
					circuitBreaker.recordFailure()
					log.Printf("receive(%s) error (attempt %d/%d): %v\n", rp.topic, consecutiveErrors, maxConsecutiveErrors, err)

					// If too many consecutive errors, back off longer
					if consecutiveErrors >= maxConsecutiveErrors {
						log.Printf("too many consecutive errors for %s, backing off for 60 seconds", rp.topic)
						select {
						case <-ctx.Done():
							return
						case <-time.After(60 * time.Second):
						}
						consecutiveErrors = 0 // reset counter after long backoff
					}

					// If the receiver link was closed by the broker (e.g., idle timeout),
					// Receive may return EOF. Try to recreate the receiver with backoff.
					if errors.Is(err, io.EOF) {
						log.Printf("EOF detected for %s, attempting to recreate receiver", rp.topic)
						_ = rp.receiver.Close(context.Background())

						var newRecv *amqp.Receiver
						var recreateErr error
						for attempt := 0; attempt < cfg.maxRetries; attempt++ {
							select {
							case <-ctx.Done():
								return
							default:
							}
							newRecv, recreateErr = session.NewReceiver(ctx, rp.topic, nil)
							if recreateErr == nil {
								rp.receiver = newRecv
								log.Printf("receiver(%s) successfully recreated after EOF (attempt %d)", rp.topic, attempt+1)
								consecutiveErrors = 0          // reset on successful recreation
								circuitBreaker.recordSuccess() // record success in circuit breaker
								break
							}
							backoff := time.Duration(1<<attempt) * time.Second
							if backoff > 30*time.Second {
								backoff = 30 * time.Second
							}
							log.Printf("receiver(%s) recreate failed (attempt %d): %v; retrying in %s\n", rp.topic, attempt+1, recreateErr, backoff)
							time.Sleep(backoff)
						}
						if recreateErr != nil {
							log.Printf("failed to recreate receiver for %s after %d attempts, will retry on next iteration", rp.topic, cfg.maxRetries)
							// Give up for now; next loop iteration will try Receive again and hit error
							continue
						}
						// Successfully recreated; continue to next iteration to Receive again
						continue
					}

					// For other errors, add a small delay before retrying
					time.Sleep(time.Duration(consecutiveErrors) * time.Second)
					continue
				}

				// Reset error counter and record success on successful message receipt
				consecutiveErrors = 0
				circuitBreaker.recordSuccess()

				// capture raw JSON
				var raw []byte
				switch body := msg.Value.(type) {
				case []byte:
					raw = body
				case string:
					raw = []byte(body)
				default:
					if len(msg.Data) > 0 {
						raw = msg.Data[0]
					}
				}

				// parse into struct if possible
				var n notification
				if len(raw) > 0 {
					_ = json.Unmarshal(raw, &n)
				}

				href := ""
				if len(n.Links) > 0 {
					href = n.Links[0].Href
				}
				op := ""
				if n.Properties != nil {
					if v, ok := n.Properties["operation"].(string); ok {
						op = v
					}
				}
				fmt.Printf("topic=%s id=%s op=%s href=%s\n", rp.topic, n.ID, op, href)

				// pretty print full JSON
				var prettyBody string
				if len(raw) > 0 {
					var pretty bytes.Buffer
					if err := json.Indent(&pretty, raw, "", "  "); err == nil {
						prettyBody = pretty.String()
						fmt.Println(prettyBody)
					} else {
						prettyBody = string(raw)
						fmt.Println(prettyBody)
					}
				}

				// email if configured
				if emailCfg.enabled && prettyBody != "" && emailQueue != nil {
					subj := fmt.Sprintf("%s %s", strings.TrimPrefix(rp.topic, "topic://"), n.ID)
					// collect links and build either proxy or redirect URLs
					var linkURLs []string
					for _, l := range n.Links {
						if strings.TrimSpace(l.Href) == "" {
							continue
						}
						if useProxyLinks() {
							linkURLs = append(linkURLs, makeProxyURL(l.Href))
						} else {
							linkURLs = append(linkURLs, makeRedirectURL(l.Href))
						}
					}
					// Queue email for sending (non-blocking)
					emailQueue.sendEmail(subj, prettyBody, linkURLs)
				}

				_ = rp.receiver.AcceptMessage(context.Background(), msg)
			}
		}()
	}

	<-ctx.Done()
	log.Println("Shutting down...")
	// shutdown health server
	hctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	_ = srv.Shutdown(hctx)
	cancel()
	for _, rp := range receivers {
		_ = rp.receiver.Close(context.Background())
	}
}
