package agent

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"agentd/internal/wire/pb"
)

type fakeToolSource struct {
	executors  []ExecutorTool
	lastCallID string
	lastTool   string
	lastArgs   json.RawMessage
}

func (f *fakeToolSource) Executors(context.Context) ([]ExecutorTool, error) {
	return f.executors, nil
}

func (f *fakeToolSource) Call(_ context.Context, _ string, tool string, args json.RawMessage) (*pb.FunctionCallOutput, error) {
	callID, clean := extractIdempotencyKey(args)
	f.lastCallID = callID
	f.lastTool = tool
	f.lastArgs = clean
	code := int32(0)
	if tool == "list_sessions" {
		return &pb.FunctionCallOutput{
			Output:          `{"sessions":[{"session_id":7,"command":"sleep 10","running":true,"age_seconds":1.5,"idle_seconds":0.2}]}`,
			OutputText:      "Wall time: 0.0010 seconds\nProcess exited with code 0\nOutput:\n{}",
			WallTimeSeconds: 0.001,
			ExitCode:        &code,
		}, nil
	}
	return &pb.FunctionCallOutput{
		Output:          "ok\n",
		OutputText:      "Wall time: 0.0010 seconds\nProcess exited with code 0\nOutput:\nok\n",
		WallTimeSeconds: 0.001,
		ExitCode:        &code,
	}, nil
}

func TestMCPComplianceAnnotationsStructuredOutputAndIdempotency(t *testing.T) {
	ctx := context.Background()
	f := false
	src := &fakeToolSource{
		executors: []ExecutorTool{
			{
				Name:        "dev-nj",
				Key:         "key-dev-nj",
				Description: "Arch Linux dev box",
				Online:      true,
				Tools:       []string{"exec_command", "write_stdin", "list_sessions", "cancel_session"},
				ToolDefs: []ToolDescriptor{
					{
						Name:  "exec_command",
						Title: "Execute Command",
						Annotations: &ToolAnnotationsView{
							Title:           "Execute Command",
							ReadOnlyHint:    true,
							DestructiveHint: &f,
							IdempotentHint:  true,
							OpenWorldHint:   &f,
						},
					},
					{Name: "list_sessions"},
					{Name: "cancel_session"},
				},
			},
		},
	}

	ms := NewMCPServer(src)
	if err := ms.Refresh(ctx); err != nil {
		t.Fatal(err)
	}

	ct, st := mcp.NewInMemoryTransports()
	if _, err := ms.Server().Connect(ctx, st, nil); err != nil {
		t.Fatal(err)
	}
	client := mcp.NewClient(&mcp.Implementation{Name: "test-client", Version: "1.0"}, nil)
	cs, err := client.Connect(ctx, ct, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer cs.Close()

	// 1. Verify tools/list exposes agentd_list_executors + annotated executor tools with OutputSchema.
	listed, err := cs.ListTools(ctx, &mcp.ListToolsParams{})
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]*mcp.Tool{}
	for _, tl := range listed.Tools {
		byName[tl.Name] = tl
	}
	for _, want := range []string{"agentd_list_executors", "dev-nj__exec_command", "dev-nj__list_sessions", "dev-nj__cancel_session"} {
		tl, ok := byName[want]
		if !ok {
			t.Fatalf("missing MCP tool %q in %v", want, byName)
		}
		if tl.Annotations == nil {
			t.Fatalf("tool %q missing MCP ToolAnnotations", want)
		}
		if tl.OutputSchema == nil {
			t.Fatalf("tool %q missing MCP OutputSchema", want)
		}
	}
	if !byName["agentd_list_executors"].Annotations.ReadOnlyHint || !byName["agentd_list_executors"].Annotations.IdempotentHint {
		t.Fatalf("agentd_list_executors annotations: %+v", byName["agentd_list_executors"].Annotations)
	}
	if !byName["dev-nj__exec_command"].Annotations.ReadOnlyHint {
		t.Fatalf("expected propagated readOnlyHint=true on dev-nj__exec_command, got %+v", byName["dev-nj__exec_command"].Annotations)
	}
	if !byName["dev-nj__list_sessions"].Annotations.ReadOnlyHint {
		t.Fatalf("expected readOnlyHint=true on list_sessions")
	}
	if byName["dev-nj__cancel_session"].Annotations.ReadOnlyHint || !byName["dev-nj__cancel_session"].Annotations.IdempotentHint {
		t.Fatalf("unexpected cancel_session annotations: %+v", byName["dev-nj__cancel_session"].Annotations)
	}

	// 2. Call fixed discovery tool and check StructuredContent.
	discRes, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: "agentd_list_executors", Arguments: map[string]any{}})
	if err != nil || discRes.IsError || discRes.StructuredContent == nil {
		t.Fatalf("agentd_list_executors: err=%v res=%+v", err, discRes)
	}

	// 3. Call exec_command with idempotency_key and verify stripping + structured output.
	execRes, err := cs.CallTool(ctx, &mcp.CallToolParams{
		Name:      "dev-nj__exec_command",
		Arguments: map[string]any{"cmd": "uname -a", "idempotency_key": "idem-001"},
	})
	if err != nil || execRes.IsError || execRes.StructuredContent == nil {
		t.Fatalf("exec_command: err=%v res=%+v", err, execRes)
	}
	if src.lastCallID != "idem-001" {
		t.Fatalf("idempotency_key not forwarded as call_id: got %q", src.lastCallID)
	}
	var cleaned map[string]any
	if err := json.Unmarshal(src.lastArgs, &cleaned); err != nil {
		t.Fatal(err)
	}
	if _, leaked := cleaned["idempotency_key"]; leaked {
		t.Fatalf("idempotency_key must be stripped before executor strict decode: %s", src.lastArgs)
	}

	// 4. Call list_sessions and check StructuredContent parses sessions array.
	lsRes, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: "dev-nj__list_sessions", Arguments: map[string]any{}})
	if err != nil || lsRes.IsError || lsRes.StructuredContent == nil {
		t.Fatalf("list_sessions: err=%v res=%+v", err, lsRes)
	}
}
