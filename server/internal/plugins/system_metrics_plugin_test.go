package plugins

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestSystemMetricsProcessPluginReturnsReadOnlySnapshot(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the plugin runtime requires Unix-domain sockets")
	}
	serverRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	repoRoot := filepath.Dir(serverRoot)
	pluginSource := filepath.Join(serverRoot, "cmd", "mounvix-system-metrics")
	manifestPath := filepath.Join(repoRoot, "plugins", "system-metrics", "plugin.json")
	manifestBytes, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatalf("read system-metrics manifest: %v", err)
	}
	manifest, err := ParseManifest(strings.NewReader(string(manifestBytes)))
	if err != nil {
		t.Fatalf("parse system-metrics manifest: %v", err)
	}
	if err := manifest.Validate("0.2.4", "arm64"); err != nil {
		t.Fatalf("validate system-metrics manifest: %v", err)
	}

	binaryPath := filepath.Join(t.TempDir(), "mounvix-system-metrics")
	goTool := filepath.Join(runtime.GOROOT(), "bin", "go")
	build := exec.Command(goTool, "build", "-trimpath", "-o", binaryPath, ".")
	build.Dir = pluginSource
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build system-metrics plugin: %v\n%s", err, output)
	}

	pluginRoot := filepath.Join(t.TempDir(), "installed")
	packageRoot := filepath.Join(pluginRoot, manifest.ID)
	binaryDir := filepath.Join(packageRoot, "bin")
	if err := os.MkdirAll(binaryDir, 0o700); err != nil {
		t.Fatal(err)
	}
	installedBinary := filepath.Join(binaryDir, "mounvix-system-metrics")
	binary, err := os.ReadFile(binaryPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(installedBinary, binary, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(packageRoot, "plugin.json"), manifestBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	plugin := &Plugin{ID: manifest.ID, Enabled: true, Available: true, Source: SourcePackage, Command: installedBinary, Manifest: &manifest}
	registry := &Registry{
		pluginRoot:     pluginRoot,
		packageEnabled: map[string]bool{manifest.ID: true},
		sources: map[PluginSource]map[string]*Plugin{
			SourcePackage: {manifest.ID: plugin},
			SourceLegacy:  {},
			SourceBuiltin: {},
		},
	}
	dataDir, err := os.MkdirTemp("", "sm-")
	if err != nil {
		t.Fatalf("create short runtime data directory: %v", err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(dataDir); err != nil {
			t.Errorf("remove runtime data directory: %v", err)
		}
	})
	runtime := NewRuntime(dataDir, registry)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	const runID = "run-0123456789abcdef"
	result, err := runtime.CallWithRunID(ctx, manifest.ID, "plugin.runJob", json.RawMessage(`{"job_id":"snapshot"}`), runID)
	if err != nil {
		t.Fatalf("metrics job: %v", err)
	}
	var snapshot struct {
		CPUPercent float64    `json:"cpu_percent"`
		LoadAvg    [3]float64 `json:"load_average"`
		Memory     struct {
			TotalBytes     uint64  `json:"total_bytes"`
			AvailableBytes uint64  `json:"available_bytes"`
			UsedBytes      uint64  `json:"used_bytes"`
			UsedPercent    float64 `json:"used_percent"`
		} `json:"memory"`
	}
	if err := json.Unmarshal(result, &snapshot); err != nil {
		t.Fatalf("decode metrics result: %v", err)
	}
	if snapshot.CPUPercent < 0 || snapshot.CPUPercent > 100 {
		t.Fatalf("CPU percent out of range: %.2f", snapshot.CPUPercent)
	}
	if snapshot.Memory.TotalBytes == 0 || snapshot.Memory.AvailableBytes > snapshot.Memory.TotalBytes || snapshot.Memory.UsedBytes+snapshot.Memory.AvailableBytes != snapshot.Memory.TotalBytes {
		t.Fatalf("invalid memory snapshot: %+v", snapshot.Memory)
	}
	if snapshot.Memory.UsedPercent < 0 || snapshot.Memory.UsedPercent > 100 {
		t.Fatalf("memory percent out of range: %.2f", snapshot.Memory.UsedPercent)
	}
	log, err := NewLogStore(runtime.dataDir).ReadRun("plugins", manifest.ID, runID)
	if err != nil {
		t.Fatalf("read metrics job log: %v", err)
	}
	for _, key := range []string{"cpu_percent", "load_average", "memory", "total_bytes"} {
		if !strings.Contains(string(log), key) {
			t.Errorf("job log missing %q", key)
		}
	}
	if strings.Contains(string(log), "password") || strings.Contains(string(log), "token") {
		t.Fatal("metrics job log contains a credential-like field")
	}
}

func TestSystemMetricsIPKControlAndManifestMatchCatalogIdentity(t *testing.T) {
	serverRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	repoRoot := filepath.Dir(serverRoot)
	artifact := filepath.Join(repoRoot, "plugins", "system-metrics", "0.1.0", "mounvix-system-metrics_0.1.0_aarch64-3.10.ipk")
	metadata, err := (systemPackageMetadataReader{}).Read(context.Background(), artifact, "ipk", "system-metrics", "0.2.4", "arm64")
	if err != nil {
		t.Fatalf("read system-metrics package metadata: %v", err)
	}
	want := PackageMetadata{Package: "system-metrics", Version: "0.1.0", Architecture: "aarch64-3.10", PluginID: "system-metrics", PluginVersion: "0.1.0"}
	if metadata != want {
		t.Fatalf("package metadata = %+v, want %+v", metadata, want)
	}
	if !catalogArchEqual(metadata.Architecture, "arm64") {
		t.Fatalf("Entware package architecture %q does not match the catalog's aarch64 entry", metadata.Architecture)
	}
}
