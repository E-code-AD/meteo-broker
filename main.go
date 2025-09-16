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
	amqpURL  string
	username string
	password string
	clientID string
	topics   []string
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

func readEmailConfig() emailConfig {
	ec := emailConfig{
		host:          strings.TrimSpace(os.Getenv("SMTP_HOST")),
		port:          strings.TrimSpace(os.Getenv("SMTP_PORT")),
		username:      os.Getenv("SMTP_USERNAME"),
		password:      os.Getenv("SMTP_PASSWORD"),
		from:          strings.TrimSpace(os.Getenv("MAIL_FROM")),
		subjectPrefix: os.Getenv("MAIL_SUBJECT_PREFIX"),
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

	// Build plain-text body with links (if any)
	plainBody := body
	if len(links) > 0 {
		var b strings.Builder
		b.WriteString("Links:\n")
		for _, u := range links {
			if strings.TrimSpace(u) == "" {
				continue
			}
			b.WriteString("- ")
			b.WriteString(u)
			b.WriteString("\n")
		}
		b.WriteString("\n")
		b.WriteString(body)
		plainBody = b.String()
	}
	message.SetBody("text/plain", plainBody)

	// HTML alternative with clickable links
	var htmlBody strings.Builder
	if len(links) > 0 {
		htmlBody.WriteString("<ul>")
		for _, u := range links {
			if strings.TrimSpace(u) == "" {
				continue
			}
			htmlBody.WriteString("<li><a href=\"")
			htmlBody.WriteString(html.EscapeString(u))
			htmlBody.WriteString("\" target=\"_blank\" rel=\"noopener noreferrer\">")
			htmlBody.WriteString(html.EscapeString(u))
			htmlBody.WriteString("</a></li>")
		}
		htmlBody.WriteString("</ul>")
	}
	htmlBody.WriteString("<pre>")
	htmlBody.WriteString(html.EscapeString(body))
	htmlBody.WriteString("</pre>")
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
		amqpURL:  firstNonEmpty(os.Getenv("AMQP_URL"), "amqps://aviation-notifications.service.metoffice.gov.uk"),
		username: firstNonEmpty(os.Getenv("AMQP_USERNAME"), "subscriber"),
		password: firstNonEmpty(os.Getenv("AMQP_PASSWORD"), "PUBLICACCESS"),
		clientID: os.Getenv("AMQP_CLIENT_ID"),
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
	}

	log.Printf("Connecting to %s as %s (clientID=%s)\n", cfg.amqpURL, cfg.username, cfg.clientID)
	client, err := amqp.Dial(ctx, cfg.amqpURL, &connOpts)
	if err != nil {
		log.Fatalf("dial: %v", err)
	}
	defer client.Close()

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
			for {
				select {
				case <-ctx.Done():
					return
				default:
				}

				// Block until a message or context cancellation
				msg, err := rp.receiver.Receive(ctx, nil)
				if err != nil {
					if ctx.Err() != nil {
						return
					}
					log.Printf("receive(%s) error: %v\n", rp.topic, err)
					continue
				}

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
				if emailCfg.enabled && prettyBody != "" {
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
					go func(subject, body string, links []string) {
						if err := sendEmail(emailCfg, subject, body, links); err != nil {
							log.Printf("email error: %v\n", err)
						}
					}(subj, prettyBody, linkURLs)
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
