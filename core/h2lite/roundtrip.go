package h2lite

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
)

// RoundTrip sends req on the connection and returns its response, as x/net's ClientConn.RoundTrip does for the
// enrollment client, the speed test and DNS over HTTPS: the request's header in lower case without connection-specific
// fields, Content-Length when known, the body streamed with flow control, and the response body closing (resetting)
// the stream. It adds no User-Agent or Accept-Encoding.
func (cc *ClientConn) RoundTrip(req *http.Request) (*http.Response, error) {
	ctx := req.Context()
	authority := req.Host
	if authority == "" && req.URL != nil {
		authority = req.URL.Host
	}
	if req.URL == nil || authority == "" {
		if req.Body != nil {
			req.Body.Close()
		}
		return nil, errors.New("h2lite: request without a URL or host")
	}
	if err := ctx.Err(); err != nil {
		if req.Body != nil {
			req.Body.Close()
		}
		return nil, err
	}
	scheme := req.URL.Scheme
	if scheme == "" {
		scheme = "https"
	}
	path := req.URL.RequestURI()
	if req.Method == http.MethodConnect {
		path = ""
	}
	var header []HeaderField
	for name, values := range req.Header {
		lower := strings.ToLower(name)
		switch lower {
		case "connection", "proxy-connection", "keep-alive", "transfer-encoding", "upgrade", "host", "content-length":
			continue
		case "te":
			if !containsTrailers(values) {
				continue
			}
			values = []string{"trailers"}
		}
		for _, v := range values {
			header = append(header, HeaderField{Name: lower, Value: v})
		}
	}
	// ContentLength 0 with a body other than http.NoBody means "unknown", as for net/http and x/net.
	hasBody := req.Body != nil && req.Body != http.NoBody
	closeBody := func() {
		if req.Body != nil {
			req.Body.Close()
		}
	}
	if req.ContentLength > 0 {
		header = append(header, HeaderField{Name: "content-length", Value: strconv.FormatInt(req.ContentLength, 10)})
	}
	method := req.Method
	if method == "" {
		method = http.MethodGet
	}
	stream, err := cc.NewStream(ctx, Request{
		Method: method, Scheme: scheme, Authority: authority, Path: path, Header: header, EndStream: !hasBody,
	})
	if err != nil {
		closeBody()
		return nil, err
	}
	// The request's context ends the stream until the response body is closed or read to its end.
	release := context.AfterFunc(ctx, func() { stream.Close() })
	if hasBody {
		go func() {
			defer req.Body.Close()
			if _, err := io.Copy(stream, req.Body); err != nil {
				stream.Close()
				return
			}
			_ = stream.CloseWrite()
		}()
	}
	head, err := stream.Response(ctx)
	if err != nil {
		release()
		stream.Close()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}
	response := &http.Response{
		Status:        strconv.Itoa(head.Status) + " " + http.StatusText(head.Status),
		StatusCode:    head.Status,
		Proto:         "HTTP/2.0",
		ProtoMajor:    2,
		Header:        make(http.Header, len(head.Header)),
		ContentLength: -1,
		Request:       req,
		Body:          &responseBody{stream: stream, ctx: ctx, release: release},
	}
	for _, f := range head.Header {
		response.Header.Add(f.Name, f.Value)
	}
	if n, err := strconv.ParseInt(response.Header.Get("Content-Length"), 10, 64); err == nil && n >= 0 {
		response.ContentLength = n
	}
	if req.Method == http.MethodHead {
		response.Body = http.NoBody
		release()
		stream.Close()
	}
	return response, nil
}

func containsTrailers(values []string) bool {
	for _, v := range values {
		for part := range strings.SplitSeq(v, ",") {
			if strings.EqualFold(strings.TrimSpace(part), "trailers") {
				return true
			}
		}
	}
	return false
}

// responseBody reads a response's DATA; Close resets the stream unless it has ended.
type responseBody struct {
	stream  *Stream
	ctx     context.Context
	release func() bool
}

func (b *responseBody) Read(p []byte) (int, error) {
	n, err := b.stream.Read(p)
	switch {
	case err == io.EOF:
		b.release()
	case err != nil && b.ctx.Err() != nil:
		return n, b.ctx.Err()
	}
	return n, err
}

func (b *responseBody) Close() error {
	b.release()
	return b.stream.Close()
}
