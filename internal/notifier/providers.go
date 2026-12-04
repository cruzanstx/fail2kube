package notifier

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// DefaultPushoverURL is the default Pushover Messages API endpoint.
const DefaultPushoverURL = "https://api.pushover.net/1/messages.json"

const (
	discordColorRed    = 0xE74C3C
	discordColorGreen  = 0x2ECC71
	discordColorOrange = 0xE67E22
	discordColorGrey   = 0x95A5A6
)

func buildProviderRequest(ctx context.Context, event Event, target TargetConfig, creds resolvedCredentials) (*http.Request, error) {
	switch target.Provider {
	case ProviderGeneric:
		return buildGenericRequest(ctx, event, target, creds)
	case ProviderDiscord:
		return buildDiscordRequest(ctx, event, creds)
	case ProviderSlack:
		return buildSlackRequest(ctx, event, creds)
	case ProviderNtfy:
		return buildNtfyRequest(ctx, event, target, creds)
	case ProviderPushover:
		return buildPushoverRequest(ctx, event, creds)
	default:
		return nil, fmt.Errorf("unsupported provider %q", target.Provider)
	}
}

func buildGenericRequest(ctx context.Context, event Event, target TargetConfig, creds resolvedCredentials) (*http.Request, error) {
	if creds.URL == "" {
		return nil, errors.New("generic provider requires a URL")
	}

	body, err := json.Marshal(event)
	if err != nil {
		return nil, fmt.Errorf("marshal event: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, creds.URL, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range target.Headers {
		req.Header.Set(k, v)
	}
	if creds.Token != "" {
		req.Header.Set("Authorization", "Bearer "+creds.Token)
	}
	return req, nil
}

type discordWebhookPayload struct {
	Embeds []discordEmbed `json:"embeds"`
}

type discordEmbed struct {
	Title     string              `json:"title"`
	Color     int                 `json:"color"`
	Fields    []discordEmbedField `json:"fields,omitempty"`
	Footer    *discordEmbedFooter `json:"footer,omitempty"`
	Timestamp string              `json:"timestamp,omitempty"`
}

type discordEmbedField struct {
	Name   string `json:"name"`
	Value  string `json:"value"`
	Inline bool   `json:"inline,omitempty"`
}

type discordEmbedFooter struct {
	Text string `json:"text"`
}

func buildDiscordRequest(ctx context.Context, event Event, creds resolvedCredentials) (*http.Request, error) {
	if creds.URL == "" {
		return nil, errors.New("discord provider requires a webhook URL")
	}

	fields := make([]discordEmbedField, 0, 8)
	if event.IP != "" {
		fields = append(fields, discordEmbedField{Name: "IP", Value: event.IP, Inline: true})
	}
	if policy := formatPolicy(event); policy != "" {
		fields = append(fields, discordEmbedField{Name: "Policy", Value: policy, Inline: true})
	}
	if event.Mode != "" {
		fields = append(fields, discordEmbedField{Name: "Mode", Value: event.Mode, Inline: true})
	}
	if event.Country != "" {
		fields = append(fields, discordEmbedField{Name: "Country", Value: event.Country, Inline: true})
	}
	if event.OffenseCount > 0 {
		fields = append(fields, discordEmbedField{Name: "Offenses", Value: fmt.Sprintf("%d", event.OffenseCount), Inline: true})
	}
	if exp := formatExpiry(event); exp != "" {
		fields = append(fields, discordEmbedField{Name: "Expires", Value: exp, Inline: true})
	}
	if event.MaxActiveBans > 0 || event.Type == EventMaxBansReached {
		fields = append(fields, discordEmbedField{
			Name:   "Active Bans",
			Value:  fmt.Sprintf("%d/%d", event.ActiveBans, event.MaxActiveBans),
			Inline: true,
		})
	}
	if event.Reason != "" {
		fields = append(fields, discordEmbedField{Name: "Reason", Value: event.Reason, Inline: false})
	}

	payload := discordWebhookPayload{
		Embeds: []discordEmbed{
			{
				Title:     eventTitle(event),
				Color:     discordColor(event.Type),
				Fields:    fields,
				Footer:    &discordEmbedFooter{Text: "fail2kube"},
				Timestamp: event.Timestamp.UTC().Format(time.RFC3339),
			},
		},
	}

	body, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("marshal discord payload: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, creds.URL, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	return req, nil
}

type slackWebhookPayload struct {
	Text        string            `json:"text"`
	Attachments []slackAttachment `json:"attachments,omitempty"`
}

type slackAttachment struct {
	Color  string       `json:"color,omitempty"`
	Fields []slackField `json:"fields,omitempty"`
	Footer string       `json:"footer,omitempty"`
	Ts     int64        `json:"ts,omitempty"`
}

type slackField struct {
	Title string `json:"title"`
	Value string `json:"value"`
	Short bool   `json:"short,omitempty"`
}

func buildSlackRequest(ctx context.Context, event Event, creds resolvedCredentials) (*http.Request, error) {
	if creds.URL == "" {
		return nil, errors.New("slack provider requires a webhook URL")
	}

	fields := make([]slackField, 0, 8)
	if event.IP != "" {
		fields = append(fields, slackField{Title: "IP", Value: event.IP, Short: true})
	}
	if policy := formatPolicy(event); policy != "" {
		fields = append(fields, slackField{Title: "Policy", Value: policy, Short: true})
	}
	if event.Mode != "" {
		fields = append(fields, slackField{Title: "Mode", Value: event.Mode, Short: true})
	}
	if event.Country != "" {
		fields = append(fields, slackField{Title: "Country", Value: event.Country, Short: true})
	}
	if event.OffenseCount > 0 {
		fields = append(fields, slackField{Title: "Offenses", Value: fmt.Sprintf("%d", event.OffenseCount), Short: true})
	}
	if exp := formatExpiry(event); exp != "" {
		fields = append(fields, slackField{Title: "Expires", Value: exp, Short: true})
	}
	if event.MaxActiveBans > 0 || event.Type == EventMaxBansReached {
		fields = append(fields, slackField{
			Title: "Active Bans",
			Value: fmt.Sprintf("%d/%d", event.ActiveBans, event.MaxActiveBans),
			Short: true,
		})
	}
	if event.Reason != "" {
		fields = append(fields, slackField{Title: "Reason", Value: event.Reason, Short: false})
	}

	payload := slackWebhookPayload{
		Text: fmt.Sprintf("[fail2kube] %s", eventTitle(event)),
		Attachments: []slackAttachment{
			{
				Color:  slackColor(event.Type),
				Fields: fields,
				Footer: "fail2kube",
				Ts:     event.Timestamp.UTC().Unix(),
			},
		},
	}

	body, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("marshal slack payload: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, creds.URL, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	return req, nil
}

func buildNtfyRequest(ctx context.Context, event Event, target TargetConfig, creds resolvedCredentials) (*http.Request, error) {
	if creds.URL == "" {
		return nil, errors.New("ntfy provider requires a URL")
	}

	msg := formatPlainMessage(event)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, creds.URL, strings.NewReader(msg))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "text/plain; charset=utf-8")
	req.Header.Set("Title", fmt.Sprintf("[fail2kube] %s", eventTitle(event)))
	req.Header.Set("Priority", ntfyPriority(event.Type))
	req.Header.Set("Tags", ntfyTags(event.Type))

	for k, v := range target.Headers {
		req.Header.Set(k, v)
	}
	if creds.Token != "" {
		req.Header.Set("Authorization", "Bearer "+creds.Token)
	}
	return req, nil
}

type pushoverPayload struct {
	Token     string `json:"token"`
	User      string `json:"user"`
	Title     string `json:"title"`
	Message   string `json:"message"`
	Priority  int    `json:"priority"`
	Timestamp int64  `json:"timestamp,omitempty"`
}

func buildPushoverRequest(ctx context.Context, event Event, creds resolvedCredentials) (*http.Request, error) {
	if creds.Token == "" {
		return nil, errors.New("pushover provider requires an application token (secretRef.tokenKey)")
	}
	if creds.User == "" {
		return nil, errors.New("pushover provider requires a user key (secretRef.userKey)")
	}

	endpoint := creds.URL
	if endpoint == "" {
		endpoint = DefaultPushoverURL
	}

	payload := pushoverPayload{
		Token:     creds.Token,
		User:      creds.User,
		Title:     fmt.Sprintf("[fail2kube] %s", eventTitle(event)),
		Message:   formatPlainMessage(event),
		Priority:  pushoverPriority(event.Type),
		Timestamp: event.Timestamp.UTC().Unix(),
	}

	body, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("marshal pushover payload: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	return req, nil
}

func eventTitle(event Event) string {
	switch event.Type {
	case EventBan:
		if event.IP != "" {
			return fmt.Sprintf("IP Banned: %s", event.IP)
		}
		return "IP Banned"
	case EventUnban:
		if event.IP != "" {
			return fmt.Sprintf("IP Unbanned: %s", event.IP)
		}
		return "IP Unbanned"
	case EventMaxBansReached:
		if policy := formatPolicy(event); policy != "" {
			return fmt.Sprintf("Max Active Bans Reached: %s", policy)
		}
		return "Max Active Bans Reached"
	default:
		return fmt.Sprintf("Event: %s", event.Type)
	}
}

func formatPolicy(event Event) string {
	if event.Namespace != "" && event.PolicyName != "" {
		return event.Namespace + "/" + event.PolicyName
	}
	if event.PolicyName != "" {
		return event.PolicyName
	}
	return event.Namespace
}

func formatExpiry(event Event) string {
	if event.ExpiresAt != nil {
		return event.ExpiresAt.UTC().Format(time.RFC3339)
	}
	if event.Type == EventBan {
		return "Permanent"
	}
	return ""
}

func formatPlainMessage(event Event) string {
	lines := make([]string, 0, 8)
	if event.IP != "" {
		lines = append(lines, fmt.Sprintf("IP: %s", event.IP))
	}
	if policy := formatPolicy(event); policy != "" {
		lines = append(lines, fmt.Sprintf("Policy: %s", policy))
	}
	if event.Mode != "" {
		lines = append(lines, fmt.Sprintf("Mode: %s", event.Mode))
	}
	if event.Country != "" {
		lines = append(lines, fmt.Sprintf("Country: %s", event.Country))
	}
	if event.OffenseCount > 0 {
		lines = append(lines, fmt.Sprintf("Offenses: %d", event.OffenseCount))
	}
	if exp := formatExpiry(event); exp != "" {
		lines = append(lines, fmt.Sprintf("Expires: %s", exp))
	}
	if event.MaxActiveBans > 0 || event.Type == EventMaxBansReached {
		lines = append(lines, fmt.Sprintf("Active Bans: %d/%d", event.ActiveBans, event.MaxActiveBans))
	}
	if event.Reason != "" {
		lines = append(lines, fmt.Sprintf("Reason: %s", event.Reason))
	}
	return strings.Join(lines, "\n")
}

func discordColor(eventType EventType) int {
	switch eventType {
	case EventBan:
		return discordColorRed
	case EventUnban:
		return discordColorGreen
	case EventMaxBansReached:
		return discordColorOrange
	default:
		return discordColorGrey
	}
}

func slackColor(eventType EventType) string {
	switch eventType {
	case EventBan:
		return "#E74C3C"
	case EventUnban:
		return "#2ECC71"
	case EventMaxBansReached:
		return "#E67E22"
	default:
		return "#95A5A6"
	}
}

func ntfyPriority(eventType EventType) string {
	switch eventType {
	case EventMaxBansReached:
		return "high"
	case EventUnban:
		return "low"
	default:
		return "default"
	}
}

func ntfyTags(eventType EventType) string {
	switch eventType {
	case EventBan:
		return "rotating_light,shield"
	case EventUnban:
		return "white_check_mark"
	case EventMaxBansReached:
		return "warning"
	default:
		return "bell"
	}
}

func pushoverPriority(eventType EventType) int {
	switch eventType {
	case EventMaxBansReached:
		return 1
	case EventUnban:
		return -1
	default:
		return 0
	}
}
