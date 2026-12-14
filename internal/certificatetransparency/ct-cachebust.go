package certificatetransparency

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	ct "github.com/google/certificate-transparency-go"
	"github.com/google/certificate-transparency-go/client"
)

// cacheBustingLogClient wraps the CT log client to defeat CDN caching of
// get-sth responses. Cloudflare (and potentially other CDN-fronted logs)
// serve get-sth with Cache-Control max-age=3600 - the scanner's continuous
// mode learns the tree size at most once per cache epoch, so ingestion
// freshness is capped by cache TTL rather than by anything the pipeline
// does: positions rode a permanent 300-700k "lag" behind cloudflare's
// biggest log while fetch capacity sat idle. Unknown query parameters are
// ignored per HTTP semantics but participate in CDN cache keys, so a
// per-request nonce bypasses the cache. Fetching entries is unaffected -
// those URLs carry position parameters making every request unique anyway.
type cacheBustingLogClient struct {
	*client.LogClient
	httpClient *http.Client
	baseURI    string
}

func newCacheBustingLogClient(c *client.LogClient, httpClient *http.Client, baseURI string) *cacheBustingLogClient {
	return &cacheBustingLogClient{LogClient: c, httpClient: httpClient, baseURI: baseURI}
}

// GetSTH reimplements the client's GetSTH with a cache-busting nonce query
// parameter. Signature verification is kept identical by delegating to the
// embedded client's VerifySTHSignature.
func (c *cacheBustingLogClient) GetSTH(ctx context.Context) (*ct.SignedTreeHead, error) {
	nonce := fmt.Sprintf("%d", time.Now().UnixNano())
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURI+ct.GetSTHPath+"?_cb="+nonce, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", UserAgent)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	var sthResp ct.GetSTHResponse
	if err := json.NewDecoder(resp.Body).Decode(&sthResp); err != nil {
		return nil, err
	}

	sth, err := sthResp.ToSignedTreeHead()
	if err != nil {
		return nil, err
	}

	if err := c.VerifySTHSignature(*sth); err != nil {
		return nil, err
	}
	return sth, nil
}
