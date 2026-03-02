package cmd

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"

	lampreymcp "github.com/loudmumble/lamprey/internal/mcp"
	"github.com/spf13/cobra"
)

var serveCmd = &cobra.Command{
	Use:   "serve",
	Short: "Start the MCP server (stdio transport)",
	RunE: func(cmd *cobra.Command, args []string) error {
		return runMCPStdio()
	},
}

func init() {
	rootCmd.AddCommand(serveCmd)
}

// runMCPStdio implements a simple JSON-RPC stdio MCP server.
// It reads JSON-RPC requests from stdin and writes responses to stdout.
func runMCPStdio() error {
	scanner := bufio.NewScanner(os.Stdin)
	scanner.Buffer(make([]byte, 1024*1024), 1024*1024)

	for scanner.Scan() {
		line := scanner.Text()
		if line == "" {
			continue
		}

		var request map[string]interface{}
		if err := json.Unmarshal([]byte(line), &request); err != nil {
			writeError(request, -32700, "Parse error")
			continue
		}

		method, _ := request["method"].(string)
		id := request["id"]

		switch method {
		case "initialize":
			writeResult(id, map[string]interface{}{
				"protocolVersion": "2024-11-05",
				"capabilities":    map[string]interface{}{"tools": map[string]interface{}{}},
				"serverInfo":      map[string]interface{}{"name": "lamprey", "version": version},
			})

		case "tools/list":
			tools := lampreymcp.ListTools()
			toolList := make([]map[string]interface{}, len(tools))
			for i, t := range tools {
				toolList[i] = map[string]interface{}{
					"name":        t.Name,
					"description": t.Description,
					"inputSchema": map[string]interface{}{
						"type": "object",
						"properties": map[string]interface{}{
							"pcap_file": map[string]interface{}{"type": "string", "description": "Path to the PCAP file"},
						},
						"required": []string{"pcap_file"},
					},
				}
			}
			writeResult(id, map[string]interface{}{"tools": toolList})

		case "tools/call":
			params, _ := request["params"].(map[string]interface{})
			toolName, _ := params["name"].(string)
			arguments, _ := params["arguments"].(map[string]interface{})

			result, err := lampreymcp.CallTool(toolName, arguments)
			if err != nil {
				writeResult(id, map[string]interface{}{
					"content": []map[string]interface{}{{"type": "text", "text": fmt.Sprintf(`{"error": "%s"}`, err.Error())}},
					"isError": true,
				})
			} else {
				writeResult(id, map[string]interface{}{
					"content": []map[string]interface{}{{"type": "text", "text": result}},
				})
			}

		case "notifications/initialized":
			// No response needed for notifications

		default:
			writeError(request, -32601, fmt.Sprintf("Method not found: %s", method))
		}
	}

	return scanner.Err()
}

func writeResult(id interface{}, result interface{}) {
	resp := map[string]interface{}{
		"jsonrpc": "2.0",
		"id":      id,
		"result":  result,
	}
	data, _ := json.Marshal(resp)
	fmt.Fprintln(os.Stdout, string(data))
}

func writeError(request map[string]interface{}, code int, message string) {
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
	fmt.Fprintln(os.Stdout, string(data))
}
