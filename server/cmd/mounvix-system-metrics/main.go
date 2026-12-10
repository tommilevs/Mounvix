package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"time"

	"github.com/tommilevs/Mounvix/server/internal/sysmetrics"
)

const (
	pluginID   = "system-metrics"
	pluginAPI  = 1
	maxRPCSize = 1 << 20
)

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run() error {
	id := os.Getenv("MOUNVIX_PLUGIN_ID")
	if id != pluginID {
		return errors.New("Mounvix plugin ID mismatch")
	}
	apiVersion, err := strconv.Atoi(os.Getenv("MOUNVIX_API_VERSION"))
	if err != nil || apiVersion != pluginAPI {
		return errors.New("unsupported Mounvix plugin API version")
	}
	socket := os.Getenv("MOUNVIX_SOCKET")
	if socket == "" {
		return errors.New("Mounvix plugin socket is unavailable")
	}
	conn, err := net.DialTimeout("unix", socket, 5*time.Second)
	if err != nil {
		return fmt.Errorf("connect to Mounvix plugin socket: %w", err)
	}
	defer conn.Close()
	reader := bufio.NewReaderSize(conn, 64*1024)

	initialize, err := readRequest(reader)
	if err != nil {
		return fmt.Errorf("read plugin initialization: %w", err)
	}
	if initialize.Method != "plugin.initialize" {
		return sendError(conn, initialize.ID, -32601, "method not found")
	}
	var identity struct {
		PluginID   string `json:"plugin_id"`
		APIVersion int    `json:"api_version"`
	}
	if err := json.Unmarshal(initialize.Params, &identity); err != nil || identity.PluginID != pluginID || identity.APIVersion != pluginAPI {
		return sendError(conn, initialize.ID, -32602, "plugin identity or API version mismatch")
	}
	if err := writeResult(conn, initialize.ID, map[string]any{"plugin_id": pluginID, "api_version": pluginAPI, "methods": []string{"plugin.runJob"}}); err != nil {
		return fmt.Errorf("write plugin initialization: %w", err)
	}

	request, err := readRequest(reader)
	if err != nil {
		return fmt.Errorf("read metrics job: %w", err)
	}
	if request.Method != "plugin.runJob" {
		return sendError(conn, request.ID, -32601, "method not found")
	}
	var job struct {
		JobID string `json:"job_id"`
	}
	if err := json.Unmarshal(request.Params, &job); err != nil || job.JobID != "snapshot" {
		return sendError(conn, request.ID, -32602, "unknown metrics job")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	snapshot, err := sysmetrics.Collect(ctx, "/proc", 250*time.Millisecond)
	if err != nil {
		return sendError(conn, request.ID, -32000, "system metrics are unavailable")
	}
	result, err := json.Marshal(snapshot)
	if err != nil {
		return fmt.Errorf("encode metrics snapshot: %w", err)
	}
	if _, err := fmt.Fprintf(os.Stdout, "metrics_snapshot=%s\n", result); err != nil {
		return fmt.Errorf("write metrics job log: %w", err)
	}
	if err := writeRawResult(conn, request.ID, result); err != nil {
		return fmt.Errorf("write metrics response: %w", err)
	}
	return nil
}

func readRequest(reader *bufio.Reader) (rpcRequest, error) {
	var request rpcRequest
	frame, err := reader.ReadBytes('\n')
	if err != nil {
		return request, fmt.Errorf("read newline-delimited JSON-RPC frame: %w", err)
	}
	if len(frame) == 0 || len(frame) > maxRPCSize+1 {
		return request, errors.New("JSON-RPC frame size is invalid")
	}
	if err := json.Unmarshal(frame[:len(frame)-1], &request); err != nil {
		return request, fmt.Errorf("decode JSON-RPC frame: %w", err)
	}
	if request.JSONRPC != "2.0" || len(request.ID) == 0 || !json.Valid(request.ID) || request.Method == "" {
		return request, errors.New("invalid JSON-RPC request")
	}
	return request, nil
}

func writeResult(conn net.Conn, id json.RawMessage, value any) error {
	result, err := json.Marshal(value)
	if err != nil {
		return fmt.Errorf("encode JSON-RPC result: %w", err)
	}
	return writeRawResult(conn, id, result)
}

func writeRawResult(conn net.Conn, id json.RawMessage, result json.RawMessage) error {
	frame, err := json.Marshal(rpcResponse{JSONRPC: "2.0", ID: id, Result: result})
	if err != nil {
		return fmt.Errorf("encode JSON-RPC response: %w", err)
	}
	return writeFrame(conn, frame)
}

func sendError(conn net.Conn, id json.RawMessage, code int, message string) error {
	frame, err := json.Marshal(rpcResponse{JSONRPC: "2.0", ID: id, Error: &rpcError{Code: code, Message: message}})
	if err != nil {
		return fmt.Errorf("encode JSON-RPC error: %w", err)
	}
	return writeFrame(conn, frame)
}

func writeFrame(writer io.Writer, frame []byte) error {
	frame = append(frame, '\n')
	for len(frame) > 0 {
		written, err := writer.Write(frame)
		if err != nil {
			return fmt.Errorf("write JSON-RPC frame: %w", err)
		}
		if written == 0 {
			return io.ErrShortWrite
		}
		frame = frame[written:]
	}
	return nil
}
