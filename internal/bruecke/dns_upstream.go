package bruecke

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/miekg/dns"
)

const (
	defaultGlobalDNSUpstream = "https://dns.quad9.net/dns-query"
	dnsMessageMediaType      = "application/dns-message"
	dnsAttemptTimeout        = 2 * time.Second
	dnsUDPPayload            = 1232
)

func parseGlobalDNSUpstreams(raw []string) ([]*url.URL, error) {
	if len(raw) == 0 {
		raw = []string{defaultGlobalDNSUpstream}
	}

	upstreams := make([]*url.URL, 0, len(raw))
	for _, value := range raw {
		upstream, err := url.Parse(strings.TrimSpace(value))
		if err != nil || upstream.Hostname() == "" || upstream.User != nil || upstream.Fragment != "" {
			return nil, fmt.Errorf("invalid secure DNS upstream %q", value)
		}
		if port := upstream.Port(); port != "" {
			if number, err := strconv.ParseUint(port, 10, 16); err != nil || number == 0 {
				return nil, fmt.Errorf("invalid secure DNS upstream port in %q", value)
			}
		}

		switch upstream.Scheme {
		case "https":
			if upstream.Path == "" {
				upstream.Path = "/dns-query"
			}
		case "tls":
			if upstream.Path != "" || upstream.RawQuery != "" || upstream.ForceQuery {
				return nil, fmt.Errorf("DoT upstream %q must be tls://host[:port]", value)
			}
			if upstream.Port() == "" {
				upstream.Host = net.JoinHostPort(upstream.Hostname(), "853")
			}
		default:
			return nil, fmt.Errorf("global DNS upstream %q must use https:// (DoH) or tls:// (DoT)", value)
		}
		upstreams = append(upstreams, upstream)
	}
	return upstreams, nil
}

func newDoHClient(dialer *net.Dialer) *http.Client {
	if dialer == nil {
		dialer = &net.Dialer{}
	}

	return &http.Client{
		Transport: &http.Transport{
			DialContext:        dialer.DialContext,
			ForceAttemptHTTP2:  true,
			TLSClientConfig:    &tls.Config{MinVersion: tls.VersionTLS12},
			DisableCompression: true,
			MaxIdleConns:       16,
			IdleConnTimeout:    30 * time.Second,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func exchangeDoH(ctx context.Context, client *http.Client, upstream *url.URL, query *dns.Msg) (*dns.Msg, error) {
	wire, err := query.Pack()
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, upstream.String(), bytes.NewReader(wire))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", dnsMessageMediaType)
	req.Header.Set("Accept", dnsMessageMediaType)

	res, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	mediaType, _, _ := mime.ParseMediaType(res.Header.Get("Content-Type"))
	if res.StatusCode != http.StatusOK || mediaType != dnsMessageMediaType {
		return nil, fmt.Errorf("invalid DoH response: status %d, media type %q", res.StatusCode, mediaType)
	}

	wire, err = io.ReadAll(io.LimitReader(res.Body, dns.MaxMsgSize+1))
	if err != nil {
		return nil, err
	}
	if len(wire) > dns.MaxMsgSize {
		return nil, fmt.Errorf("oversized DoH response")
	}
	answer := new(dns.Msg)
	if err := answer.Unpack(wire); err != nil {
		return nil, err
	}
	return answer, nil
}

func exchangeDoT(ctx context.Context, dialer *net.Dialer, upstream *url.URL, query *dns.Msg) (*dns.Msg, error) {
	client := &dns.Client{
		Net:    "tcp-tls",
		Dialer: dialer,
		TLSConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
			ServerName: upstream.Hostname(),
		},
	}
	answer, _, err := client.ExchangeContext(ctx, query, upstream.Host)
	return answer, err
}

func exchangeDomainDNS(ctx context.Context, addr string, query *dns.Msg, stream bool) (*dns.Msg, error) {
	if !stream {
		client := &dns.Client{Net: "udp", UDPSize: dnsUDPPayload}
		answer, _, err := client.ExchangeContext(ctx, query, addr)
		if err != nil || !answer.Truncated || !validDNSReply(query, answer) {
			return answer, err
		}
	}

	client := &dns.Client{Net: "tcp"}
	answer, _, err := client.ExchangeContext(ctx, query, addr)
	return answer, err
}

func validDNSReply(query, answer *dns.Msg) bool {
	if answer == nil || !answer.Response || answer.Id != query.Id || answer.Opcode != query.Opcode || len(answer.Question) != 1 {
		return false
	}
	want, got := query.Question[0], answer.Question[0]
	return want.Qtype == got.Qtype && want.Qclass == got.Qclass && dns.CanonicalName(want.Name) == dns.CanonicalName(got.Name)
}
