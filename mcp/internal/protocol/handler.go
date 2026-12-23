package protocol

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"sync"
)

// ToolFunc handles a tools/call invocation.
type ToolFunc func(ctx context.Context, args json.RawMessage) (ToolCallResult, error)

// ResourceFunc handles a resources/read invocation.
type ResourceFunc func(ctx context.Context, uri string) ([]ResourceContents, error)

// PromptFunc handles a prompts/get invocation.
type PromptFunc func(ctx context.Context, args map[string]string) (*PromptGetResult, error)

// Dispatcher routes MCP JSON-RPC 2.0 requests to registered handlers.
type Dispatcher struct {
	info         Implementation
	instructions string

	mu            sync.RWMutex
	tools         map[string]registeredTool
	resources     map[string]registeredResource
	resourceListF func(ctx context.Context) ([]Resource, error)
	resourceReadF ResourceFunc
	prompts       map[string]registeredPrompt
}

type registeredTool struct {
	def Tool
	fn  ToolFunc
}

type registeredResource struct {
	def Resource
	fn  ResourceFunc
}

type registeredPrompt struct {
	def Prompt
	fn  PromptFunc
}

// NewDispatcher creates a new MCP JSON-RPC 2.0 dispatcher.
func NewDispatcher(name, version, instructions string) *Dispatcher {
	return &Dispatcher{
		info:         Implementation{Name: name, Version: version},
		instructions: instructions,
		tools:        make(map[string]registeredTool),
		resources:    make(map[string]registeredResource),
		prompts:      make(map[string]registeredPrompt),
	}
}

// RegisterTool registers an MCP tool and its handler.
func (d *Dispatcher) RegisterTool(def Tool, fn ToolFunc) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if def.InputSchema == nil {
		def.InputSchema = map[string]any{"type": "object", "properties": map[string]any{}}
	}
	d.tools[def.Name] = registeredTool{def: def, fn: fn}
}

// RegisterResource registers a static MCP resource URI and its reader.
func (d *Dispatcher) RegisterResource(def Resource, fn ResourceFunc) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.resources[def.URI] = registeredResource{def: def, fn: fn}
}

// SetDynamicResourceHandlers registers optional dynamic resource listing and fallback reading.
func (d *Dispatcher) SetDynamicResourceHandlers(listFn func(ctx context.Context) ([]Resource, error), readFn ResourceFunc) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.resourceListF = listFn
	d.resourceReadF = readFn
}

// RegisterPrompt registers an MCP prompt and its renderer.
func (d *Dispatcher) RegisterPrompt(def Prompt, fn PromptFunc) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.prompts[def.Name] = registeredPrompt{def: def, fn: fn}
}

// HandleRaw parses a raw JSON-RPC 2.0 payload and returns the response, or nil for notifications.
func (d *Dispatcher) HandleRaw(ctx context.Context, raw []byte) *Response {
	var req Request
	if err := json.Unmarshal(raw, &req); err != nil {
		return &Response{
			JSONRPC: JSONRPCVersion,
			ID:      json.RawMessage("null"),
			Error: &RPCError{
				Code:    CodeParseError,
				Message: fmt.Sprintf("parse error: %v", err),
			},
		}
	}
	return d.Handle(ctx, &req)
}

// Handle dispatches a parsed JSON-RPC 2.0 request. Returns nil for notifications.
func (d *Dispatcher) Handle(ctx context.Context, req *Request) *Response {
	if req.JSONRPC != JSONRPCVersion || req.Method == "" {
		if req.IsNotification() {
			return nil
		}
		return &Response{
			JSONRPC: JSONRPCVersion,
			ID:      normalizeID(req.ID),
			Error: &RPCError{
				Code:    CodeInvalidRequest,
				Message: "invalid JSON-RPC 2.0 request",
			},
		}
	}

	// Notifications do not receive a JSON-RPC response.
	switch req.Method {
	case "notifications/initialized", "notifications/cancelled":
		return nil
	}

	if req.IsNotification() {
		return nil
	}

	id := normalizeID(req.ID)
	result, rpcErr := d.dispatch(ctx, req)
	if rpcErr != nil {
		return &Response{
			JSONRPC: JSONRPCVersion,
			ID:      id,
			Error:   rpcErr,
		}
	}
	return &Response{
		JSONRPC: JSONRPCVersion,
		ID:      id,
		Result:  result,
	}
}

func (d *Dispatcher) dispatch(ctx context.Context, req *Request) (any, *RPCError) {
	switch req.Method {
	case "initialize":
		return d.handleInitialize(req.Params)
	case "ping":
		return map[string]any{}, nil
	case "tools/list":
		return d.handleToolsList(), nil
	case "tools/call":
		return d.handleToolsCall(ctx, req.Params)
	case "resources/list":
		return d.handleResourcesList(ctx)
	case "resources/read":
		return d.handleResourcesRead(ctx, req.Params)
	case "prompts/list":
		return d.handlePromptsList(), nil
	case "prompts/get":
		return d.handlePromptsGet(ctx, req.Params)
	default:
		return nil, &RPCError{
			Code:    CodeMethodNotFound,
			Message: fmt.Sprintf("method not found: %s", req.Method),
		}
	}
}

func (d *Dispatcher) handleInitialize(params json.RawMessage) (InitializeResult, *RPCError) {
	var p InitializeParams
	if len(params) > 0 && string(params) != "null" {
		if err := json.Unmarshal(params, &p); err != nil {
			return InitializeResult{}, &RPCError{
				Code:    CodeInvalidParams,
				Message: fmt.Sprintf("invalid initialize params: %v", err),
			}
		}
	}
	protoVer := ProtocolVersion
	switch p.ProtocolVersion {
	case "2024-11-05", "2025-03-26":
		protoVer = p.ProtocolVersion
	}
	return InitializeResult{
		ProtocolVersion: protoVer,
		Capabilities: ServerCapabilities{
			Tools:     &ToolsCapability{},
			Resources: &ResourcesCapability{},
			Prompts:   &PromptsCapability{},
		},
		ServerInfo:   d.info,
		Instructions: d.instructions,
	}, nil
}

func (d *Dispatcher) handleToolsList() ToolsListResult {
	d.mu.RLock()
	defer d.mu.RUnlock()
	tools := make([]Tool, 0, len(d.tools))
	for _, t := range d.tools {
		tools = append(tools, t.def)
	}
	sort.Slice(tools, func(i, j int) bool { return tools[i].Name < tools[j].Name })
	return ToolsListResult{Tools: tools}
}

func (d *Dispatcher) handleToolsCall(ctx context.Context, params json.RawMessage) (any, *RPCError) {
	var p ToolCallParams
	if err := json.Unmarshal(params, &p); err != nil || p.Name == "" {
		return nil, &RPCError{
			Code:    CodeInvalidParams,
			Message: "tools/call requires a non-empty tool name",
		}
	}
	d.mu.RLock()
	t, ok := d.tools[p.Name]
	d.mu.RUnlock()
	if !ok {
		return nil, &RPCError{
			Code:    CodeInvalidParams,
			Message: fmt.Sprintf("unknown tool: %s", p.Name),
		}
	}
	res, err := t.fn(ctx, p.Arguments)
	if err != nil {
		return ErrorResult(err.Error()), nil
	}
	return res, nil
}

func (d *Dispatcher) handleResourcesList(ctx context.Context) (any, *RPCError) {
	d.mu.RLock()
	list := make([]Resource, 0, len(d.resources))
	for _, r := range d.resources {
		list = append(list, r.def)
	}
	dynFn := d.resourceListF
	d.mu.RUnlock()

	if dynFn != nil {
		extra, err := dynFn(ctx)
		if err != nil {
			return nil, &RPCError{Code: CodeInternalError, Message: err.Error()}
		}
		list = append(list, extra...)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].URI < list[j].URI })
	return ResourcesListResult{Resources: list}, nil
}

func (d *Dispatcher) handleResourcesRead(ctx context.Context, params json.RawMessage) (any, *RPCError) {
	var p ResourceReadParams
	if err := json.Unmarshal(params, &p); err != nil || p.URI == "" {
		return nil, &RPCError{
			Code:    CodeInvalidParams,
			Message: "resources/read requires a non-empty uri",
		}
	}
	d.mu.RLock()
	r, ok := d.resources[p.URI]
	fallback := d.resourceReadF
	d.mu.RUnlock()

	var (
		contents []ResourceContents
		err      error
	)
	if ok {
		contents, err = r.fn(ctx, p.URI)
	} else if fallback != nil {
		contents, err = fallback(ctx, p.URI)
	} else {
		return nil, &RPCError{
			Code:    CodeInvalidParams,
			Message: fmt.Sprintf("unknown resource: %s", p.URI),
		}
	}
	if err != nil {
		return nil, &RPCError{Code: CodeInternalError, Message: err.Error()}
	}
	return ResourcesReadResult{Contents: contents}, nil
}

func (d *Dispatcher) handlePromptsList() PromptsListResult {
	d.mu.RLock()
	defer d.mu.RUnlock()
	prompts := make([]Prompt, 0, len(d.prompts))
	for _, p := range d.prompts {
		prompts = append(prompts, p.def)
	}
	sort.Slice(prompts, func(i, j int) bool { return prompts[i].Name < prompts[j].Name })
	return PromptsListResult{Prompts: prompts}
}

func (d *Dispatcher) handlePromptsGet(ctx context.Context, params json.RawMessage) (any, *RPCError) {
	var p PromptGetParams
	if err := json.Unmarshal(params, &p); err != nil || p.Name == "" {
		return nil, &RPCError{
			Code:    CodeInvalidParams,
			Message: "prompts/get requires a non-empty name",
		}
	}
	d.mu.RLock()
	pr, ok := d.prompts[p.Name]
	d.mu.RUnlock()
	if !ok {
		return nil, &RPCError{
			Code:    CodeInvalidParams,
			Message: fmt.Sprintf("unknown prompt: %s", p.Name),
		}
	}
	res, err := pr.fn(ctx, p.Arguments)
	if err != nil {
		return nil, &RPCError{Code: CodeInvalidParams, Message: err.Error()}
	}
	return res, nil
}

func normalizeID(id json.RawMessage) json.RawMessage {
	if len(id) == 0 {
		return json.RawMessage("null")
	}
	return id
}
