package gateway

import (
	"context"
	"net/http"

	"ampcode.com/lox/quince/internal/reviews"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// ReviewerMCP exposes no owner tools. Amp can cache discovery across threads,
// so resolve the signed thread's live grant on each call, not during setup.
func (v *AmpVerifier) ReviewerMCP(read func(context.Context, string, string, reviews.SourceRequest) (reviews.SourcePage, error)) http.Handler {
	s := mcp.NewServer(&mcp.Implementation{Name: "quince", Version: "1"}, nil)
	call := func(ctx context.Context, req reviews.SourceRequest) (*mcp.CallToolResult, reviews.SourcePage, error) {
		id := ctx.Value(ampIdentityKey{}).(ampIdentity)
		page, err := read(ctx, id.UserID, id.ThreadID, req)
		return nil, page, err
	}
	tool := func(name, description string) *mcp.Tool {
		return &mcp.Tool{Name: name, Description: description, Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true}}
	}
	type diffInput struct {
		Cursor string `json:"cursor,omitempty" jsonschema:"next from the preceding diff page; omit to start"`
	}
	type treeInput struct {
		Side   string `json:"side" jsonschema:"base or head"`
		Offset int    `json:"offset,omitempty" jsonschema:"nextOffset from the preceding page; omit to start"`
	}
	type fileInput struct {
		treeInput
		Path string `json:"path" jsonschema:"exact repository-relative file path"`
	}
	mcp.AddTool(s, tool("get_review_diff", "Read this thread's frozen diff. Pass next as cursor until done is true. The final call acknowledges delivery and returns no text."), func(ctx context.Context, _ *mcp.CallToolRequest, in diffInput) (*mcp.CallToolResult, reviews.SourcePage, error) {
		return call(ctx, reviews.SourceRequest{Tool: "get_review_diff", Cursor: in.Cursor})
	})
	mcp.AddTool(s, tool("list_review_files", "List tracked paths in this review for read_review_file. Concatenate pages until done."), func(ctx context.Context, _ *mcp.CallToolRequest, in treeInput) (*mcp.CallToolResult, reviews.SourcePage, error) {
		return call(ctx, reviews.SourceRequest{Tool: "list_review_files", Side: in.Side, Offset: in.Offset})
	})
	mcp.AddTool(s, tool("read_review_file", "Read a tracked text file in this review. Concatenate pages until done. Symlinks return their target text."), func(ctx context.Context, _ *mcp.CallToolRequest, in fileInput) (*mcp.CallToolResult, reviews.SourcePage, error) {
		return call(ctx, reviews.SourceRequest{Tool: "read_review_file", Side: in.Side, Path: in.Path, Offset: in.Offset})
	})
	return verifiedMCP(v.verifier, ampIdentity.privateReviewer, serveMCP(s))
}
