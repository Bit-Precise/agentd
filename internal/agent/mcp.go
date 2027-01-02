package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"agentd/internal/wire"
	"agentd/internal/wire/pb"
)

// ToolAnnotationsView mirrors MCP ToolAnnotations (specification 2025-06-18).
type ToolAnnotationsView struct {
	Title           string `json:"title,omitempty"`
	ReadOnlyHint    bool   `json:"readOnlyHint"`
	DestructiveHint *bool  `json:"destructiveHint,omitempty"`
	IdempotentHint  bool   `json:"idempotentHint"`
	OpenWorldHint   *bool  `json:"openWorldHint,omitempty"`
}

// ToolDescriptor describes one MCP tool exposed by an executor node.
type ToolDescriptor struct {
	Name        string               `json:"name"`
	Title       string               `json:"title,omitempty"`
	Description string               `json:"description,omitempty"`
	Annotations *ToolAnnotationsView `json:"annotations,omitempty"`
}

// ExecutorTool describes an executor for MCP (shared by the daemon and the
// stdio bridge).
type ExecutorTool struct {
	Name        string           `json:"name"`
	Key         string           `json:"key"`
	Description string           `json:"description"`
	Tools       []string         `json:"tools"`
	ToolDefs    []ToolDescriptor `json:"tool_defs,omitempty"`
	Online      bool             `json:"online"`
}

// ToolSource lists executors and runs calls.
type ToolSource interface {
	Executors(ctx context.Context) ([]ExecutorTool, error)
	Call(ctx context.Context, executor, tool string, args json.RawMessage) (*pb.FunctionCallOutput, error)
}

func boolPtr(v bool) *bool { return &v }

var toolSchemas = map[string]json.RawMessage{
	"exec_command": json.RawMessage(`{"type":"object","properties":{
"cmd":{"type":"string","description":"Command line to run (no shell features unless the executor allows a shell)"},
"workdir":{"type":"string","description":"Working directory under the executor's root; defaults to the root"},
"yield_time_ms":{"type":"integer","description":"How long to wait for output before returning (250-30000 ms)"},
"max_output_tokens":{"type":"integer","description":"Output budget in tokens"},
"idempotency_key":{"type":"string","description":"Optional caller-chosen call_id for safe retry deduplication (within TASK_DEDUP_TTL)"}},"required":["cmd"],"additionalProperties":false}`),
	"write_stdin": json.RawMessage(`{"type":"object","properties":{
"session_id":{"type":"integer","description":"Session id returned by exec_command for a still-running process"},
"chars":{"type":"string","description":"Bytes to write to the process stdin; empty to just poll for output"},
"yield_time_ms":{"type":"integer","description":"How long to wait for output (250-30000 ms)"},
"max_output_tokens":{"type":"integer","description":"Output budget in tokens"},
"idempotency_key":{"type":"string","description":"Optional caller-chosen call_id for safe retry deduplication"}},"required":["session_id"],"additionalProperties":false}`),
	"list_sessions": json.RawMessage(`{"type":"object","properties":{},"additionalProperties":false}`),
	"cancel_session": json.RawMessage(`{"type":"object","properties":{
"session_id":{"type":"integer","description":"Running session id to terminate"},
"idempotency_key":{"type":"string","description":"Optional caller-chosen call_id for safe retry deduplication"}},"required":["session_id"],"additionalProperties":false}`),
}

var toolOutputSchemas = map[string]json.RawMessage{
	"exec_command": json.RawMessage(`{"type":"object","properties":{
"output":{"type":"string"},
"output_text":{"type":"string"},
"wall_time_seconds":{"type":"number"},
"exit_code":{"type":"integer"},
"session_id":{"type":"integer"},
"is_error":{"type":"boolean"},
"error_message":{"type":"string"}},"required":["output","wall_time_seconds"]}`),
	"write_stdin": json.RawMessage(`{"type":"object","properties":{
"output":{"type":"string"},
"output_text":{"type":"string"},
"wall_time_seconds":{"type":"number"},
"exit_code":{"type":"integer"},
"session_id":{"type":"integer"},
"is_error":{"type":"boolean"},
"error_message":{"type":"string"}},"required":["output","wall_time_seconds"]}`),
	"list_sessions": json.RawMessage(`{"type":"object","properties":{
"sessions":{"type":"array","items":{"type":"object","properties":{
"session_id":{"type":"integer"},
"command":{"type":"string"},
"running":{"type":"boolean"},
"age_seconds":{"type":"number"},
"idle_seconds":{"type":"number"}},"required":["session_id","running"]}}},"required":["sessions"]}`),
	"cancel_session": json.RawMessage(`{"type":"object","properties":{
"output":{"type":"string"},
"output_text":{"type":"string"},
"wall_time_seconds":{"type":"number"},
"exit_code":{"type":"integer"},
"is_error":{"type":"boolean"},
"error_message":{"type":"string"}},"required":["output","wall_time_seconds"]}`),
}

var toolDescriptions = map[string]string{
	"exec_command":   "Runs a command on the remote executor and returns its output. If the process is still running after yield_time_ms, the result carries a session_id for write_stdin / cancel_session.",
	"write_stdin":    "Writes to the stdin of a running exec_command session on the remote executor (or polls output when chars is empty) and returns new output.",
	"list_sessions":  "Lists running unified exec sessions owned by this submitter on the remote executor.",
	"cancel_session": "Terminates a running unified exec session owned by this submitter on the remote executor.",
}

var toolTitles = map[string]string{
	"exec_command":   "Execute Command",
	"write_stdin":    "Write Session Stdin",
	"list_sessions":  "List Running Sessions",
	"cancel_session": "Cancel Running Session",
}

func defaultToolAnnotations(tool string) *mcp.ToolAnnotations {
	switch tool {
	case "list_sessions":
		return &mcp.ToolAnnotations{
			Title:           toolTitles[tool],
			ReadOnlyHint:    true,
			DestructiveHint: boolPtr(false),
			IdempotentHint:  true,
			OpenWorldHint:   boolPtr(false),
		}
	case "cancel_session":
		return &mcp.ToolAnnotations{
			Title:           toolTitles[tool],
			ReadOnlyHint:    false,
			DestructiveHint: boolPtr(true),
			IdempotentHint:  true,
			OpenWorldHint:   boolPtr(false),
		}
	case "write_stdin":
		return &mcp.ToolAnnotations{
			Title:           toolTitles[tool],
			ReadOnlyHint:    false,
			DestructiveHint: boolPtr(true),
			IdempotentHint:  false,
			OpenWorldHint:   boolPtr(true),
		}
	default:
		return &mcp.ToolAnnotations{
			Title:           toolTitles[tool],
			ReadOnlyHint:    false,
			DestructiveHint: boolPtr(true),
			IdempotentHint:  false,
			OpenWorldHint:   boolPtr(true),
		}
	}
}

func toMCPAnnotations(tool string, v *ToolAnnotationsView) *mcp.ToolAnnotations {
	if v == nil {
		return defaultToolAnnotations(tool)
	}
	title := v.Title
	if title == "" {
		title = toolTitles[tool]
	}
	return &mcp.ToolAnnotations{
		Title:           title,
		ReadOnlyHint:    v.ReadOnlyHint,
		DestructiveHint: v.DestructiveHint,
		IdempotentHint:  v.IdempotentHint,
		OpenWorldHint:   v.OpenWorldHint,
	}
}

// mcpServer exposes executors as MCP-compliant tools:
//   - fixed read-only discovery tool `agentd_list_executors`
//   - dynamic executor tools `<executor>__<tool>` with ToolAnnotations & OutputSchema
type mcpServer struct {
	srv *mcp.Server
	src ToolSource

	mu         sync.Mutex
	tools      map[string]string // tool name -> signature fingerprint (so annotation/online changes re-register)
	fixedAdded bool
}

// NewMCPServer builds an MCP server over a tool source.
func NewMCPServer(src ToolSource) *mcpServer {
	return &mcpServer{srv: mcp.NewServer(&mcp.Implementation{Name: "agentd", Version: Version}, &mcp.ServerOptions{
		Instructions: "Use agentd_list_executors to inspect available executor nodes. Dynamic tools are named <executor>__<tool> and carry MCP ToolAnnotations (readOnlyHint, destructiveHint, idempotentHint, openWorldHint) derived from each executor's policy."}),
		src: src, tools: map[string]string{}}
}

// Server returns the underlying MCP server.
func (m *mcpServer) Server() *mcp.Server { return m.srv }

func (m *mcpServer) ensureFixedToolsLocked() {
	if m.fixedAdded {
		return
	}
	m.fixedAdded = true
	m.srv.AddTool(&mcp.Tool{
		Name:        "agentd_list_executors",
		Title:       "List Executors",
		Description: "Lists all agentd executor nodes visible in the workspace directory, their online status, description, and advertised tools.",
		InputSchema: json.RawMessage(`{"type":"object","properties":{},"additionalProperties":false}`),
		OutputSchema: json.RawMessage(`{"type":"object","properties":{"executors":{"type":"array","items":{"type":"object","properties":{
"name":{"type":"string"},"key":{"type":"string"},"description":{"type":"string"},"online":{"type":"boolean"},
"tools":{"type":"array","items":{"type":"string"}}},"required":["name","key","online"]}}},"required":["executors"]}`),
		Annotations: &mcp.ToolAnnotations{
			Title:           "List Executors",
			ReadOnlyHint:    true,
			DestructiveHint: boolPtr(false),
			IdempotentHint:  true,
			OpenWorldHint:   boolPtr(false),
		},
	}, func(ctx context.Context, _ *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		exs, err := m.src.Executors(ctx)
		if err != nil {
			return &mcp.CallToolResult{IsError: true, Content: []mcp.Content{&mcp.TextContent{Text: "agentd: " + err.Error()}}}, nil
		}
		if exs == nil {
			exs = []ExecutorTool{}
		}
		payload := map[string]any{"executors": exs}
		raw, _ := json.MarshalIndent(payload, "", "  ")
		return &mcp.CallToolResult{
			Content:           []mcp.Content{&mcp.TextContent{Text: string(raw)}},
			StructuredContent: payload,
		}, nil
	})
}

// Refresh synchronizes the tool list (including annotations and online status)
// with the executors.
func (m *mcpServer) Refresh(ctx context.Context) error {
	exs, err := m.src.Executors(ctx)
	if err != nil {
		return err
	}
	want := map[string]bool{}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ensureFixedToolsLocked()
	for _, e := range exs {
		if e.Name == "" {
			continue
		}
		defs := e.ToolDefs
		if len(defs) == 0 {
			names := e.Tools
			if len(names) == 0 {
				names = []string{"exec_command", "write_stdin", "list_sessions", "cancel_session"}
			}
			for _, tn := range names {
				defs = append(defs, ToolDescriptor{Name: tn})
			}
		}
		for _, td := range defs {
			schema, ok := toolSchemas[td.Name]
			if !ok {
				continue
			}
			name := e.Name + "__" + td.Name
			want[name] = true
			desc := fmt.Sprintf("[agentd executor %q", e.Name)
			if !e.Online {
				desc += ", offline"
			}
			desc += "] "
			if td.Description != "" {
				desc += td.Description
			} else {
				desc += toolDescriptions[td.Name]
			}
			if e.Description != "" {
				desc += " Node description (from node " + e.Name + "): " + e.Description
			}
			title := td.Title
			if title == "" {
				title = toolTitles[td.Name]
			}
			if title != "" {
				title = e.Name + ": " + title
			}
			ann := toMCPAnnotations(td.Name, td.Annotations)
			annJSON, _ := json.Marshal(ann)
			sig := fmt.Sprintf("%s|%s|%s|%s", e.Key, title, desc, annJSON)
			if m.tools[name] == sig {
				continue
			}
			executor, tool := e.Key, td.Name
			m.srv.AddTool(&mcp.Tool{
				Name:         name,
				Title:        title,
				Description:  desc,
				InputSchema:  schema,
				OutputSchema: toolOutputSchemas[td.Name],
				Annotations:  ann,
			}, func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
				return m.call(ctx, executor, tool, req.Params.Arguments), nil
			})
			m.tools[name] = sig
		}
	}
	var gone []string
	for name := range m.tools {
		if !want[name] {
			gone = append(gone, name)
			delete(m.tools, name)
		}
	}
	if len(gone) > 0 {
		sort.Strings(gone)
		m.srv.RemoveTools(gone...)
	}
	return nil
}

// extractIdempotencyKey strips the optional MCP `idempotency_key` parameter
// from args before forwarding to the executor (which validates strict arguments)
// and returns it as the protocol call_id.
func extractIdempotencyKey(args json.RawMessage) (callID string, clean json.RawMessage) {
	if len(args) == 0 {
		return "", json.RawMessage("{}")
	}
	var obj map[string]json.RawMessage
	if json.Unmarshal(args, &obj) != nil {
		return "", args
	}
	raw, ok := obj["idempotency_key"]
	if !ok {
		return "", args
	}
	var key string
	if json.Unmarshal(raw, &key) == nil {
		callID = strings.TrimSpace(key)
	}
	delete(obj, "idempotency_key")
	b, err := json.Marshal(obj)
	if err != nil {
		return callID, args
	}
	return callID, b
}

func (m *mcpServer) call(ctx context.Context, executor, tool string, args json.RawMessage) *mcp.CallToolResult {
	if len(args) == 0 {
		args = json.RawMessage("{}")
	}
	out, err := m.src.Call(ctx, executor, tool, args)
	if err != nil {
		msg := err.Error()
		if st := wire.StatusOf(err); st != pb.Status_OK && !strings.Contains(msg, st.String()) {
			msg = st.String() + ": " + msg
		}
		return &mcp.CallToolResult{IsError: true, Content: []mcp.Content{&mcp.TextContent{Text: "agentd: " + msg}}}
	}
	text := out.OutputText
	if text == "" {
		text = out.Output
	}
	if out.IsError && out.ErrorMessage != "" {
		text = strings.TrimSpace(text + "\n" + out.ErrorMessage)
	}
	structured := buildStructuredOutput(tool, out)
	return &mcp.CallToolResult{
		IsError:           out.IsError,
		Content:           []mcp.Content{&mcp.TextContent{Text: text}},
		StructuredContent: structured,
	}
}

func buildStructuredOutput(tool string, out *pb.FunctionCallOutput) any {
	if tool == "list_sessions" {
		var parsed map[string]any
		if json.Unmarshal([]byte(strings.TrimSpace(out.Output)), &parsed) == nil {
			return parsed
		}
	}
	m := map[string]any{
		"output":            out.Output,
		"output_text":       out.OutputText,
		"wall_time_seconds": out.WallTimeSeconds,
		"is_error":          out.IsError,
	}
	if out.ExitCode != nil {
		m["exit_code"] = out.GetExitCode()
	}
	if out.SessionId != nil {
		m["session_id"] = out.GetSessionId()
	}
	if out.ErrorMessage != "" {
		m["error_message"] = out.ErrorMessage
	}
	return m
}

// agentSource serves tools from the daemon itself.
type agentSource struct{ a *Agent }

func (s agentSource) Executors(ctx context.Context) ([]ExecutorTool, error) {
	return s.a.Executors(), nil
}

func (s agentSource) Call(ctx context.Context, executor, tool string, args json.RawMessage) (*pb.FunctionCallOutput, error) {
	key, _, err := s.a.ResolveExecutor(executor)
	if err != nil {
		return nil, err
	}
	callID, cleanArgs := extractIdempotencyKey(args)
	if callID == "" {
		callID = NewCallID()
	}
	return s.a.Submit(ctx, key, &pb.FunctionCall{CallId: callID, Name: tool, Arguments: string(cleanArgs)})
}

// Executors lists the executors this submitter can see.
func (a *Agent) Executors() []ExecutorTool {
	var out []ExecutorTool
	for _, e := range a.state.executorList() {
		t := ExecutorTool{Name: e.Name, Key: keyString(e.Identity), Description: e.Info.Description, Online: e.Info.Online}
		for _, ti := range e.Info.Tools {
			t.Tools = append(t.Tools, ti.Name)
			td := ToolDescriptor{Name: ti.Name, Title: ti.Title, Description: ti.Description}
			if ann := ti.Annotations; ann != nil {
				td.Annotations = &ToolAnnotationsView{
					Title:           ann.Title,
					ReadOnlyHint:    ann.ReadOnlyHint,
					DestructiveHint: ann.DestructiveHint,
					IdempotentHint:  ann.IdempotentHint,
					OpenWorldHint:   ann.OpenWorldHint,
				}
			}
			t.ToolDefs = append(t.ToolDefs, td)
		}
		out = append(out, t)
	}
	return out
}

func (a *Agent) startMCP(ctx context.Context, cfg *Config) error {
	a.mcp = NewMCPServer(agentSource{a})
	_ = a.mcp.Refresh(ctx)
	addr := net.JoinHostPort(cfg.Roles.Submitter.MCP.Address, fmt.Sprint(cfg.Roles.Submitter.MCP.Port))
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("mcp: %w", err)
	}
	a.mcpLn = ln
	h := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return a.mcp.srv }, nil)
	srv := &http.Server{Handler: h, ReadHeaderTimeout: 10 * time.Second}
	go srv.Serve(ln)
	a.log.Info("mcp server listening", "url", "http://"+ln.Addr().String()+"/mcp")
	return nil
}

// MCPAddr reports the MCP listener (tests).
func (a *Agent) MCPAddr() string {
	if a.mcpLn == nil {
		return ""
	}
	return a.mcpLn.Addr().String()
}

// onDirectoryChange refreshes what depends on the directory.
func (a *Agent) onDirectoryChange() {
	if a.mcp != nil {
		go a.mcp.Refresh(context.Background())
	}
	a.emitWatch("directory")
}
