package cmd

import (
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

// runMCPStdio implements a JSON-RPC 2.0 stdio MCP server.
// It reads JSON-RPC requests from in and writes responses to out.
func runMCPStdio(in io.Reader, out io.Writer) error {
	dec := json.NewDecoder(in)

	for {
		var request map[string]interface{}
		if err := dec.Decode(&request); err != nil {
			if err == io.EOF {
				return nil
			}
			writeError(out, nil, -32700, "Parse error")
			return nil
		}

		method, _ := request["method"].(string)
		id, hasID := request["id"]

		switch method {
		case "initialize":
			writeResult(out, id, map[string]interface{}{
				"protocolVersion": "2024-11-05",
				"capabilities":    map[string]interface{}{"tools": map[string]interface{}{}},
				"serverInfo":      map[string]interface{}{"name": "lamprey", "version": version},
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
				writeResult(out, id, map[string]interface{}{
					"content": []map[string]interface{}{{"type": "text", "text": result}},
				})
			}

		case "notifications/initialized":
			// No response needed for notifications

		default:
			if !hasID {
				// JSON-RPC 2.0: do not reply to unknown notifications.
				continue
			}
			writeError(out, request, -32601, fmt.Sprintf("Method not found: %s", method))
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
