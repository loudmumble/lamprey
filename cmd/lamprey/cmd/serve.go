package cmd

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"

	lampreymcp "github.com/loudmumble/lamprey/pkg/mcp"
	"github.com/spf13/cobra"
)

var serveCmd = &cobra.Command{
	Use:   "serve",
	Short: "Start the MCP server (stdio transport)",
	RunE: func(cmd *cobra.Command, args []string) error {
		return runMCPStdio(cmd.InOrStdin(), cmd.OutOrStdout())
	},
}

func init() {
	rootCmd.AddCommand(serveCmd)
}

func hasTopLevelError(rawJSON string) bool {
	var obj map[string]interface{}
	if err := json.Unmarshal([]byte(rawJSON), &obj); err != nil {
		return false
	}
	if errVal, ok := obj["error"]; ok && errVal != nil {
		if s, ok := errVal.(string); ok {
			return s != ""
		}
		return true
	}
	return false
}

// runMCPStdio implements a JSON-RPC 2.0 stdio MCP server.
// It reads line-delimited JSON-RPC requests from in and writes responses to out,
// recovering gracefully from individual malformed JSON lines.
func runMCPStdio(in io.Reader, out io.Writer) error {
	reader := bufio.NewReader(in)

	for {
		line, readErr := reader.ReadBytes('\n')
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) == 0 {
			if readErr == io.EOF {
				return nil
			}
			if readErr != nil {
				return readErr
			}
			continue
		}

		var request map[string]interface{}
		if err := json.Unmarshal(trimmed, &request); err != nil {
			writeError(out, nil, -32700, "Parse error")
			if readErr == io.EOF {
				return nil
			}
			continue
		}

		method, _ := request["method"].(string)
		id, hasID := request["id"]

		switch method {
		case "initialize":
			writeResult(out, id, map[string]interface{}{
				"protocolVersion": "2024-11-05",
				"capabilities": map[string]interface{}{
					"tools":     map[string]interface{}{},
					"resources": map[string]interface{}{},
					"prompts":   map[string]interface{}{},
				},
				"serverInfo": map[string]interface{}{"name": "lamprey", "version": version},
			})

		case "tools/list":
			tools := lampreymcp.ListTools()
			toolList := make([]map[string]interface{}, len(tools))
			for i, t := range tools {
				schema := t.InputSchema
				if schema == nil {
					schema = map[string]interface{}{
						"type":       "object",
						"properties": map[string]interface{}{},
					}
				}
				toolList[i] = map[string]interface{}{
					"name":        t.Name,
					"description": t.Description,
					"inputSchema": schema,
				}
			}
			writeResult(out, id, map[string]interface{}{"tools": toolList})

		case "tools/call":
			params, _ := request["params"].(map[string]interface{})
			toolName, _ := params["name"].(string)
			arguments, _ := params["arguments"].(map[string]interface{})

			result, err := lampreymcp.CallTool(toolName, arguments)
			if err != nil {
				errPayload, _ := json.Marshal(map[string]string{"error": err.Error()})
				writeResult(out, id, map[string]interface{}{
					"content": []map[string]interface{}{{"type": "text", "text": string(errPayload)}},
					"isError": true,
				})
			} else {
				resObj := map[string]interface{}{
					"content": []map[string]interface{}{{"type": "text", "text": result}},
				}
				if hasTopLevelError(result) {
					resObj["isError"] = true
				}
				writeResult(out, id, resObj)
			}

		case "resources/list":
			writeResult(out, id, map[string]interface{}{
				"resources": lampreymcp.ListResources(),
			})

		case "resources/read":
			params, _ := request["params"].(map[string]interface{})
			uri, _ := params["uri"].(string)
			text, mime, err := lampreymcp.ReadResource(uri)
			if err != nil {
				writeError(out, request, -32602, err.Error())
			} else {
				writeResult(out, id, map[string]interface{}{
					"contents": []map[string]interface{}{
						{"uri": uri, "mimeType": mime, "text": text},
					},
				})
			}

		case "prompts/list":
			writeResult(out, id, map[string]interface{}{
				"prompts": lampreymcp.ListPrompts(),
			})

		case "prompts/get":
			params, _ := request["params"].(map[string]interface{})
			promptName, _ := params["name"].(string)
			promptArgs, _ := params["arguments"].(map[string]interface{})
			promptRes, err := lampreymcp.GetPrompt(promptName, promptArgs)
			if err != nil {
				writeError(out, request, -32602, err.Error())
			} else {
				writeResult(out, id, promptRes)
			}

		case "notifications/initialized":
			// No response needed for notifications

		case "ping":
			// MCP liveness check: respond with an empty result.
			if hasID {
				writeResult(out, id, map[string]interface{}{})
			}

		default:
			if !hasID {
				// JSON-RPC 2.0: do not reply to unknown notifications.
				if readErr == io.EOF {
					return nil
				}
				continue
			}
			writeError(out, request, -32601, fmt.Sprintf("Method not found: %s", method))
		}

		if readErr == io.EOF {
			return nil
		}
	}
}

func writeResult(out io.Writer, id interface{}, result interface{}) {
	resp := map[string]interface{}{
		"jsonrpc": "2.0",
		"id":      id,
		"result":  result,
	}
	data, _ := json.Marshal(resp)
	fmt.Fprintln(out, string(data))
}

func writeError(out io.Writer, request map[string]interface{}, code int, message string) {
	var id interface{}
	if request != nil {
		id = request["id"]
	}
	resp := map[string]interface{}{
		"jsonrpc": "2.0",
		"id":      id,
		"error":   map[string]interface{}{"code": code, "message": message},
	}
	data, _ := json.Marshal(resp)
	fmt.Fprintln(out, string(data))
}
